import { after } from "next/server";
import type { Pool, PoolClient } from "pg";
import type { AuthPolicy } from "./auth-policy/policy";
import type { AuthEnvironment } from "./configuration";
import { projectEmailEnvironment } from "./configuration";
import { authenticationEmail } from "./email/authentication";
import { emailConfigured, sendAuthEmail } from "./email/send";
import { rememberLoginMethod } from "./features/last-login-method";
import { checkChallenge, handlePhone, phonePaths } from "./managed/phone";
import { platformServiceScope } from "./managed/storage";
import { createPlatformDeletionGuard } from "./platform-deletion-guard";
import type { createPlatformSessionRevocation } from "./platform-issuer-logout";
import {
	createPlatformSessionIssuer,
	platformMfaDestination,
} from "./platform-session-issuance";
import { platformVerificationMail } from "./platform-verification-mail";
import { platformCredentialRealm } from "./projects/credential-realm";
import { readLegacySessionCookie } from "./projects/legacy-session-cookie";
import type { createOwnedPendingMfa } from "./projects/owned-mfa";
import { createOwnedProjectAccountDeletion } from "./projects/owned-project-account-deletion";
import {
	accountLinkError,
	accountLinkJson,
	accountLinkRedirect,
} from "./projects/owned-project-account-links";
import { createOwnedProjectEmailChange } from "./projects/owned-project-email-change";
import { createOwnedProjectEmailOtpVerification } from "./projects/owned-project-email-otp-verification";
import { createOwnedProjectEmailSignIn } from "./projects/owned-project-email-sign-in";
import {
	afterOwnedProjectCommit,
	createProjectEngineStore,
	projectUserResponse,
} from "./projects/owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "./projects/owned-project-native-admission";
import { createOwnedProjectPasswordChange } from "./projects/owned-project-password-change";
import { createOwnedProjectPasswordSafety } from "./projects/owned-project-password-safety";
import { createOwnedProjectProfile } from "./projects/owned-project-profile";
import {
	createOwnedProjectSecurity,
	projectSecurityBlockedCode,
	projectSecurityBlockedMessage,
} from "./projects/owned-project-security";
import { createOwnedRecoveryHttp } from "./projects/owned-recovery-http";
import { createOwnedSignUpHttp } from "./projects/owned-sign-up";

const postPaths = new Set([
	...phonePaths,
	"/sign-up/email",
	"/is-username-available",
	"/request-password-reset",
	"/reset-password",
	"/send-verification-email",
	"/change-password",
	"/change-email",
	"/update-user",
	"/delete-user",
	"/email-otp/request-password-reset",
	"/forget-password/email-otp",
	"/email-otp/reset-password",
	"/email-otp/send-verification-otp",
	"/email-otp/verify-email",
	"/email-otp/check-verification-otp",
	"/email-otp/request-email-change",
	"/email-otp/change-email",
	"/sign-in/email-otp",
	"/sign-in/magic-link",
]);

const mailPaths = new Set([
	"request-password-reset",
	"send-verification-email",
	"sign-in/magic-link",
	"email-otp/send-verification-otp",
	"email-otp/request-password-reset",
	"forget-password/email-otp",
]);

type Options = {
	database: Pool;
	env: AuthEnvironment;
	issuer: string;
	signingSecret: string;
	securitySecret: string;
	sessions: ReturnType<typeof createPlatformSessionIssuer>;
	mfa: ReturnType<typeof createOwnedPendingMfa>;
	revocation: Pick<
		ReturnType<typeof createPlatformSessionRevocation>,
		"deliver"
	>;
	readBody: (request: Request) => Promise<unknown>;
	readPolicy: () => Promise<AuthPolicy>;
	trustedIP: (request: Request) => string | null;
	requireTrustedIP: boolean;
	trustedOrigins: readonly string[];
	notifyNewDevice?: (
		user: { name: string; email: string },
		request: Request,
	) => Promise<void>;
	checkPasswordSafety?: ReturnType<typeof createOwnedProjectPasswordSafety>;
};

const forbidden = () =>
	accountLinkError(
		403,
		"FORBIDDEN",
		"This authentication request is not permitted.",
	);
const blocked = () =>
	accountLinkError(
		429,
		projectSecurityBlockedCode,
		projectSecurityBlockedMessage,
	);

/** Serve platform credential flows from the installed public identity and proof tables. */
export function createPlatformCredentials(options: Options) {
	const { issuer, database, sessions, signingSecret } = options;
	const prefix = `${issuer.startsWith("https:") ? "__Secure-" : ""}better-auth.`;
	const store = createProjectEngineStore(database, "public");
	const security = createOwnedProjectSecurity({
		...options,
		secret: options.securitySecret,
	});
	const deviceCookies = createPlatformSessionIssuer({
		...options,
		signingSecret: options.securitySecret,
	});
	const managed = { store, env: options.env, scope: platformServiceScope };
	const environment = projectEmailEnvironment(options.env);
	const origins = new Set([issuer, ...options.trustedOrigins]);
	const sendVerification = platformVerificationMail(
		database,
		issuer,
		signingSecret,
		environment,
	);
	const beforeDelete = createPlatformDeletionGuard(database, "self");
	const checkPasswordSafety =
		options.checkPasswordSafety ?? createOwnedProjectPasswordSafety();
	const publicLinkBaseURL = issuer + "/api/auth";
	const profile = createOwnedProjectProfile(store, issuer);
	const auditContext = (request: Request) => ({
		ipAddress: security.trustedIP(request) ?? undefined,
		userAgent: request.headers.get("user-agent") ?? undefined,
	});
	const readToken = (request: Request, name = "session_token") =>
		readLegacySessionCookie(request.headers, prefix + name, signingSecret);

	async function current(request: Request, client?: PoolClient) {
		const token = readToken(request);
		if (!token) return null;
		const row = await store.session(token, 0, client);
		return row ? { ...row, token } : null;
	}

	function checkCallback(url: URL) {
		return origins.has(url.origin) && !url.username && !url.password
			? { url }
			: null;
	}

	async function limited(request: Request, operation: string) {
		const primary = [
			"sign-up/email",
			"change-email",
			"change-password",
		].includes(operation);
		const mail = mailPaths.has(operation);
		const otp =
			operation.startsWith("email-otp/") || operation === "sign-in/email-otp";
		const max =
			operation === "sign-in/magic-link" || operation === "magic-link/verify"
				? 5
				: primary || otp || mail
					? 3
					: 100;
		return store.transaction((client) =>
			admitOwnedProjectNativeRoute(
				client,
				options.trustedIP(request),
				`/${operation}`,
				{
					max,
					windowMs: primary ? 10_000 : 60_000,
				},
			),
		);
	}

	async function admit(request: Request, operation: string, email?: string) {
		const meter = await limited(request, operation);
		if (meter) return meter;
		const signup = operation === "sign-up/email";
		const message = mailPaths.has(operation);
		const proof = [
			"magic-link/verify",
			"sign-in/email-otp",
			"email-otp/verify-email",
		].includes(operation);
		if (
			(signup || message || proof) &&
			(await store.transaction((client) =>
				security.admit(client, request, { email, signup, message }),
			))
		)
			return blocked();
		if (signup) {
			const failure = await checkChallenge(managed, request, "register");
			if (failure) return failure;
		}
		return { allowed: true as const, retryAfter: 0 };
	}

	return async function dispatch(
		path: string,
		incoming: Request,
	): Promise<Response | undefined> {
		const post = postPaths.has(path);
		const get =
			["/verify-email", "/magic-link/verify", "/delete-user/callback"].includes(
				path,
			) || /^\/reset-password\/[^/]+$/.test(path);
		if (!post && !get) return;
		if (incoming.method !== (post ? "POST" : "GET"))
			return accountLinkJson(
				{ code: "METHOD_NOT_ALLOWED", message: "Method not allowed." },
				405,
				new Headers({ Allow: post ? "POST" : "GET" }),
			);
		const origin = incoming.headers.get("origin");
		if (
			new URL(incoming.url).origin !== issuer ||
			incoming.headers.has("authorization") ||
			(origin !== null && !origins.has(origin)) ||
			(post &&
				(incoming.headers.get("sec-fetch-site") === "cross-site" ||
					(!origin &&
						(incoming.headers.has("cookie") ||
							incoming.headers.has("sec-fetch-site")))))
		)
			return forbidden();

		// Installed server clients omit Origin on credential requests without ambient browser authority.
		let request = incoming;
		if (post && !origin) {
			const headers = new Headers(incoming.headers);
			headers.set("origin", issuer);
			request = new Request(incoming, { headers });
		}
		const policy = await options.readPolicy();
		const browser = await current(request);
		if (
			path === "/email-otp/request-email-change" ||
			path === "/email-otp/change-email"
		) {
			if (!browser)
				return accountLinkError(401, "UNAUTHORIZED", "Unauthorized");
			return accountLinkJson(
				{ message: "Change email with OTP is disabled" },
				400,
			);
		}
		if (
			policy.mfaMode === "required" &&
			browser &&
			!browser.session.impersonatedBy &&
			(!browser.user.emailVerified || !browser.user.twoFactorEnabled)
		)
			return forbidden();
		if (
			!policy.emailAndPasswordEnabled &&
			[
				"/request-password-reset",
				"/reset-password",
				"/change-password",
			].includes(path)
		)
			return accountLinkError(
				403,
				"FORBIDDEN",
				"Password authentication is disabled for this application.",
			);

		// Keep database effects within the request lease. Mail can run after the response once its proof has committed.
		const delivery: (() => Promise<void>)[] = [];
		const defer = (work: () => Promise<void>) => {
			try {
				after(work);
			} catch {
				// Standalone HTTP hosts have no Next.js request context.
				delivery.push(work);
			}
		};
		const reportFailure = () =>
			console.error("AllAuth platform authentication email delivery failed.");

		async function finish(
			client: PoolClient,
			userId: string,
			path: string,
			callback?: string,
		) {
			const user = await store.lockUser(client, userId);
			if (
				!user ||
				user.banned ||
				user.directoryDisabled ||
				user.directoryManaged ||
				user.isAnonymous ||
				!user.emailVerified ||
				(policy.mfaMode === "required" && !user.twoFactorEnabled)
			)
				return forbidden();
			if (await security.denySession(client, request, user.email))
				return blocked();
			const headers = new Headers();
			const existing =
				path === "/verify-email" ? await current(request, client) : null;
			let token: string;
			let persistent = true;
			if (
				existing?.user.id === user.id &&
				!existing.session.impersonatedBy &&
				(await store.lockSession(client, existing.token, user.id, false))
			) {
				token = existing.token;
				persistent = !readToken(request, "dont_remember");
			} else {
				if (user.twoFactorEnabled) {
					const trusted = await options.mfa.rotateTrustedDevice(
						client,
						user.id,
						request.headers,
					);
					if (trusted.setCookie)
						headers.append("set-cookie", trusted.setCookie);
					if (!trusted.trusted) {
						const challenge = await options.mfa.issue(client, user.id);
						if (!challenge) return forbidden();
						headers.append("set-cookie", sessions.expire("session_token"));
						headers.append("set-cookie", sessions.expire("dont_remember"));
						headers.append("set-cookie", challenge.setCookie);
						await store.recordEvent(client, {
							type: "auth.mfa-required",
							outcome: "success",
							...auditContext(request),
							metadata: { path },
						});
						if (callback) {
							const target = platformMfaDestination(
								new URL(callback, issuer),
								issuer,
								signingSecret,
							);
							return accountLinkRedirect(target, headers);
						}
						return accountLinkJson(
							{
								twoFactorRedirect: true,
								twoFactorMethods: challenge.twoFactorMethods,
							},
							200,
							headers,
						);
					}
				}
				const session = await sessions.issue(client, {
					userId,
					lifetime: policy.sessionExpiresInSeconds,
					request,
					path,
				});
				token = session.token;
				headers.append("set-cookie", sessions.expire("dont_remember"));
				await store.recordEvent(client, {
					type: "auth.sign-in",
					outcome: "success",
					userId,
					actorId: userId,
					targetId: session.id,
					...auditContext(request),
					metadata: { path },
				});
				const device = await security.registerDevice(
					client,
					request,
					userId,
					readLegacySessionCookie(
						request.headers,
						prefix + "control_device",
						options.securitySecret,
					),
				);
				headers.append(
					"set-cookie",
					deviceCookies.cookie("control_device", device.token, 180 * 86_400),
				);
				if (device.notify && options.notifyNewDevice)
					afterOwnedProjectCommit(client, () =>
						delivery.push(async () => {
							try {
								await options.notifyNewDevice?.(user, request);
							} catch {
								await store.transaction((tx) =>
									security.notificationFailed(tx, request, userId),
								);
							}
						}),
					);
			}
			headers.append(
				"set-cookie",
				sessions.cookie(
					"session_token",
					token,
					persistent ? policy.sessionExpiresInSeconds : undefined,
				),
			);
			rememberLoginMethod(
				headers,
				"better-auth.",
				path,
				issuer.startsWith("https:"),
			);
			if (callback)
				return accountLinkRedirect(new URL(callback, issuer), headers);
			if (path === "/verify-email")
				return accountLinkJson({ status: true, user: null }, 200, headers);
			const value = projectUserResponse(user);
			if (path === "/sign-in/phone-number")
				return accountLinkJson({ user: value }, 200, headers);
			if (path === "/magic-link/verify") {
				const live = await store.session(token, 0, client);
				return accountLinkJson(
					{ token, user: value, session: { ...live?.session, token } },
					200,
					headers,
				);
			}
			return accountLinkJson(
				{
					...(path === "/email-otp/verify-email" && { status: true }),
					token,
					user: value,
				},
				200,
				headers,
			);
		}

		const shared = {
			database,
			project: platformCredentialRealm,
			basePath: "/api/auth",
			baseURL: issuer,
			publicLinkBaseURL,
			policy,
			signingSecret,
			trustedOrigins: options.trustedOrigins,
			email: { environment },
			checkPasswordSafety,
			auditContext,
			admit,
			defer,
			onDeliveryFailure: reportFailure,
		} as const;

		async function authority(client: PoolClient, req: Request) {
			const session = await current(req, client);
			return (
				session && {
					userId: session.user.id,
					sessionId: session.session.id,
					token: session.token,
					impersonatedBy: session.session.impersonatedBy,
					eligible:
						policy.mfaMode !== "required" ||
						Boolean(
							session.user.emailVerified && session.user.twoFactorEnabled,
						),
				}
			);
		}

		async function revoke(client: PoolClient, userId: string, path: string) {
			const removed = await store.revoke({ userId }, path, true, client);
			if (!removed) throw new Error("Platform session revocation unavailable.");
			if (removed.targets.length)
				afterOwnedProjectCommit(client, () =>
					delivery.push(() => options.revocation.deliver(removed.targets)),
				);
		}

		const links = {
			...shared,
			authority,
			async deliver(input: {
				kind: string;
				user: { email: string };
				url: string;
			}) {
				const deletion = input.kind === "delete-account";
				const title = deletion
					? "Confirm account deletion"
					: "Confirm email change";
				await sendAuthEmail(environment, {
					to: input.user.email,
					fromName: "AllAuth",
					subject: deletion
						? "Confirm deleting your AllAuth account"
						: "Confirm your AllAuth email change",
					react: authenticationEmail({
						title,
						description: deletion
							? "Follow this link to confirm permanently deleting your AllAuth account."
							: "Follow this link to confirm changing your AllAuth account email.",
						actionLabel: title,
						url: input.url,
					}),
				});
			},
		};
		async function handle() {
			if (phonePaths.has(path)) {
				if (!origin) return forbidden();
				if (
					(path === "/phone-number/send-otp" ||
						path === "/sign-in/phone-number") &&
					(await store.transaction((tx) =>
						security.admit(tx, request, {
							message: path === "/phone-number/send-otp",
						}),
					))
				)
					return blocked();
				return handlePhone({
					...managed,
					request,
					path,
					body: await options.readBody(request),
					signingSecret: options.securitySecret,
					trustedIP: security.trustedIP(request),
					current: (tx) => current(request, tx),
					finish: (tx, id) => finish(tx, id, path),
				});
			}
			if (path === "/sign-up/email" || path === "/is-username-available") {
				return createOwnedSignUpHttp({
					...shared,
					verification: emailConfigured(environment)
						? {
								callbackURLs: [issuer + "/"],
								callbackPolicy: checkCallback,
								defer,
								send: sendVerification,
								onFailure: reportFailure,
							}
						: undefined,
				})(request);
			}
			if (path === "/update-user") {
				const meter = await limited(request, "update-user");
				if (meter) return meter;
				const result = await profile(
					await options.readBody(request),
					browser && { userId: browser.user.id, token: browser.token },
					auditContext(request),
				);
				return "token" in result
					? accountLinkJson(
							{ status: true },
							200,
							new Headers({
								"set-cookie": sessions.cookie(
									"session_token",
									result.token,
									readToken(request, "dont_remember")
										? undefined
										: policy.sessionExpiresInSeconds,
								),
							}),
						)
					: accountLinkError(result.status, result.code, result.message);
			}
			if (path === "/change-password") {
				const meter = await limited(request, "change-password");
				if (meter) return meter;
				return createOwnedProjectPasswordChange({
					...shared,
					readAuthority: current,
					async lockAuthority(client, req) {
						const active = await current(req, client);
						if (
							!active ||
							!(await store.lockUser(client, active.user.id)) ||
							!(await store.lockSession(
								client,
								active.token,
								active.user.id,
								false,
							))
						)
							return null;
						return current(req, client);
					},
					async rotateSession(client, req, { user }) {
						await revoke(client, user.id, path);
						const session = await sessions.issue(client, {
							userId: user.id,
							path,
							lifetime: policy.sessionExpiresInSeconds,
							request: req,
						});
						return {
							token: session.token,
							headers: new Headers({
								"set-cookie": sessions.cookie(
									"session_token",
									session.token,
									policy.sessionExpiresInSeconds,
								),
							}),
						};
					},
				}).change(request, await options.readBody(request));
			}
			if (path === "/delete-user" || path === "/delete-user/callback") {
				if (!post && !new URL(request.url).searchParams.has("token"))
					return accountLinkError(
						400,
						"VALIDATION_ERROR",
						"A token is required.",
					);
				const meter = await limited(request, path.slice(1));
				if (meter) return meter;
				const deletion = createOwnedProjectAccountDeletion({
					...links,
					beforeDelete,
					async revokeSessions(client, _, userId, deletePath) {
						await revoke(client, userId, deletePath);
						const headers = new Headers();
						for (const name of [
							"session_token",
							"session_data",
							"dont_remember",
						])
							headers.append("set-cookie", sessions.expire(name));
						return headers;
					},
				});
				return post
					? deletion.start(request, await options.readBody(request))
					: deletion.confirm(request);
			}
			if (path === "/change-email" || path === "/verify-email") {
				const change = createOwnedProjectEmailChange({
					...links,
					admitVerification: (req) => limited(req, "verify-email"),
					complete: (client, input) =>
						finish(client, input.user.id, "/verify-email", input.callbackURL),
				});
				if (path === "/change-email") {
					const meter = await limited(request, "change-email");
					return (
						meter ?? change.start(request, await options.readBody(request))
					);
				}
				const changed = await change.verify(request);
				if (changed) return changed;
			}
			if (path === "/send-verification-email" && browser) {
				const raw = await options.readBody(request.clone() as Request);
				if (
					raw &&
					typeof raw === "object" &&
					"email" in raw &&
					typeof raw.email === "string"
				) {
					if (browser.user.email.toLowerCase() !== raw.email.toLowerCase())
						return accountLinkError(400, "EMAIL_MISMATCH", "Email mismatch");
					if (browser.user.emailVerified)
						return accountLinkError(
							400,
							"EMAIL_ALREADY_VERIFIED",
							"Email is already verified",
						);
				}
			}
			const recovery = createOwnedRecoveryHttp({
				...shared,
				resetCallbackURLs: [issuer + "/reset-password"],
				verificationCallbackURLs: [issuer + "/"],
				callbackPolicy: checkCallback,
				prepareEmailOtpReset: async () => browser?.user.id,
				completeVerification: (input) =>
					finish(
						input.client,
						input.user.id,
						"/verify-email",
						input.callbackURL,
					),
			});
			const recovered = await recovery(request);
			if (recovered) return recovered;
			const verified = await createOwnedProjectEmailOtpVerification({
				...shared,
				completeVerification: (input) =>
					finish(input.client, input.user.id, "/email-otp/verify-email"),
				onVerificationFailure: ({ client, request: req, email }) =>
					security.failed(client, req, "/email-otp/verify-email", { email }),
			})(request);
			if (verified) return verified;
			return createOwnedProjectEmailSignIn({
				...shared,
				callbackURLs: [
					issuer + "/",
					issuer + "/account",
					issuer + "/console",
					issuer + "/auth-error",
				],
				hostedCallbackPolicy: checkCallback,
				completeSignIn: (input) =>
					finish(input.client, input.user.id, input.path, input.callbackURL),
			})(request);
		}
		const response = await handle();
		for (const work of delivery) await work();
		return response ?? undefined;
	};
}
