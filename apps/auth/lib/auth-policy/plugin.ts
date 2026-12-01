import type { BetterAuthPlugin } from "better-auth";
import {
	createAuthMiddleware,
	getAuthoritativeSessionFromCtx,
} from "better-auth/api";
import { httpError } from "../http-error";
import { readLegacyServerSessionBearer } from "../projects/legacy-session-cookie";
import { passwordPolicyError } from "./password";
import type { AuthPolicy } from "./policy";

const passwordFields: Record<string, "password" | "newPassword"> = {
	"/sign-up/email": "password",
	"/admin/create-user": "password",
	"/project-admin/create-user": "password",
	"/change-password": "newPassword",
	"/set-password": "newPassword",
	"/reset-password": "newPassword",
	"/admin/set-user-password": "newPassword",
	"/project-admin/set-user-password": "newPassword",
	"/email-otp/reset-password": "password",
	"/phone-number/reset-password": "newPassword",
};

/** Applies application password, signup and MFA rules without changing native plugin schemas. */
export function authPolicyPlugin(
	policy: AuthPolicy,
	options: { project?: boolean } = {},
) {
	const validateNewPassword = (password: unknown) => {
		if (typeof password !== "string") return;
		const message = passwordPolicyError(password, policy.passwordPolicy);
		if (message)
			throw httpError("BAD_REQUEST", {
				code:
					password.length < policy.passwordPolicy.minLength
						? "PASSWORD_TOO_SHORT"
						: password.length > policy.passwordPolicy.maxLength
							? "PASSWORD_TOO_LONG"
							: "PASSWORD_REQUIREMENTS_NOT_MET",
				message,
			});
	};
	return {
		id: "allauth-auth-policy",
		options: { passwordPolicy: policy.passwordPolicy },
		init(context) {
			return {
				options: {
					databaseHooks: {
						user: {
							create: {
								before: async (_user, ctx) => {
									const managed = Boolean(
										ctx?.path &&
											(/^\/(admin|project-admin)\//.test(ctx.path) ||
												ctx.path.startsWith("/scim/")),
									);
									if (!policy.signUpEnabled && !managed)
										throw httpError("FORBIDDEN", {
											message:
												"New account registration is disabled for this application.",
										});
								},
							},
						},
						session: {
							create: {
								before: async (session, ctx) => {
									if (policy.mfaMode !== "required" || session.impersonatedBy)
										return;
									const user = await (
										ctx?.context.internalAdapter || context.internalAdapter
									).findUserById(session.userId);
									const enrolled = user as typeof user & {
										twoFactorEnabled?: boolean;
									};
									if (
										!enrolled ||
										enrolled.twoFactorEnabled !== true ||
										enrolled.emailVerified !== true
									)
										throw httpError("FORBIDDEN", {
											message:
												"This application requires an already verified account enrolled in MFA.",
										});
								},
							},
						},
					},
				},
			};
		},
		hooks: {
			before: [
				// The server-only setPassword API has no route. Inspect its operation ID
				// in the matcher, before the middleware normalizes the hook context.
				{
					matcher: (ctx) =>
						!ctx.path &&
						"operationId" in ctx &&
						ctx.operationId === "setPassword",
					handler: createAuthMiddleware(async (ctx) => {
						validateNewPassword(ctx.body?.newPassword);
					}),
				},
				{
					matcher: () => true,
					handler: createAuthMiddleware(async (ctx) => {
						const field = passwordFields[ctx.path || ""];
						if (field) validateNewPassword(ctx.body?.[field]);
						if (
							!policy.emailAndPasswordEnabled &&
							[
								"/sign-in/email",
								"/sign-in/username",
								"/set-password",
								"/change-password",
								"/reset-password",
								"/request-password-reset",
							].includes(ctx.path || "")
						)
							throw httpError("FORBIDDEN", {
								message:
									"Password authentication is disabled for this application.",
							});
						if (
							policy.mfaMode === "required" &&
							ctx.path === "/two-factor/disable"
						)
							throw httpError("FORBIDDEN", {
								message:
									"MFA cannot be disabled while this application requires it.",
							});
						if (!policy.signUpEnabled && ctx.path === "/sign-in/anonymous")
							throw httpError("FORBIDDEN", {
								message:
									"New guest sessions are disabled for this application.",
							});
						const projectKeyMutation =
							options.project &&
							[
								"/api-key/create",
								"/api-key/update",
								"/api-key/delete",
							].includes(ctx.path || "");
						const requiresMfa =
							policy.mfaMode === "required" && ctx.path !== "/sign-out";
						if (!projectKeyMutation && !requiresMfa) return;
						const headers = ctx.request?.headers ?? ctx.headers;
						const signedSession =
							options.project && ctx.path?.startsWith("/api-key/") && headers
								? readLegacyServerSessionBearer(headers, ctx.context.secret)
								: null;
						// Native bearer headers are merged only after the before hooks finish.
						// Re-read the verified server session here before it can authorize a key action.
						const observed = signedSession
							? await ctx.context.internalAdapter.findSession(signedSession)
							: await getAuthoritativeSessionFromCtx(ctx);
						const current =
							observed &&
							new Date(observed.session.expiresAt).getTime() > Date.now()
								? observed
								: null;
						if (projectKeyMutation && current?.session.impersonatedBy)
							throw httpError("FORBIDDEN", {
								message:
									"Authentication changes and account deletion are unavailable during impersonation.",
							});
						if (
							requiresMfa &&
							current &&
							!current.session.impersonatedBy &&
							(current.user.twoFactorEnabled !== true ||
								current.user.emailVerified !== true)
						)
							throw httpError("FORBIDDEN", {
								message:
									"This application requires an already verified account enrolled in MFA.",
							});
					}),
				},
			],
		},
	} satisfies BetterAuthPlugin;
}
