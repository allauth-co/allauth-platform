import type { Pool } from "pg";
import { defaultAuthPolicy } from "./auth-policy/policy";
import { authPolicyRepository } from "./auth-policy/storage";
import { clerkCompatiblePasswords } from "./clerk-password";
import type { AuthEnvironment } from "./configuration";
import {
	authOrigin,
	isPlatformAdmin,
	setting,
	trustedOrigins,
} from "./configuration";
import { phoneOperations } from "./managed/schema";
import { readPlatformHttpSession } from "./platform-get-session";
import type { createPlatformIssuerSessionReader } from "./platform-issuer-session";
import type { createPlatformIssuerStore } from "./platform-issuer-store";
import {
	readLegacyServerSessionBearer,
	readLegacySessionCookie,
} from "./projects/legacy-session-cookie";
import { issuerJSON } from "./projects/owned-project-issuer-http";

export const platformUtilityRoutes = new Map<
	string,
	{ methods: string[]; max: number }
>([
	["/ok", { methods: ["GET"], max: 100 }],
	["/error", { methods: ["GET"], max: 100 }],
	["/open-api/generate-schema", { methods: ["GET"], max: 100 }],
	["/update-session", { methods: ["POST"], max: 100 }],
	["/verify-password", { methods: ["POST"], max: 100 }],
]);

/** Bind the installed platform schema, password check and core HTTP operations to its live realm. */
export function createPlatformUtilities(options: {
	database: Pool;
	env: AuthEnvironment;
	signingSecret: string;
	cookiePrefix: string;
	store: ReturnType<typeof createPlatformIssuerStore>;
	readSession: ReturnType<typeof createPlatformIssuerSessionReader>;
	readBrowserBody(request: Request): Promise<unknown>;
}) {
	const {
		database,
		env,
		signingSecret,
		cookiePrefix,
		store,
		readSession,
		readBrowserBody,
	} = options;
	const issuer = authOrigin(env);
	const endpointBase = issuer + "/api/auth";
	return async function handle(path: string, request: Request) {
		const url = new URL(request.url);
		if (path === "/ok") return issuerJSON({ ok: true });
		if (path === "/error") {
			const target = new URL("/auth-error", issuer);
			const error = url.searchParams.get("error") ?? "UNKNOWN";
			target.searchParams.set(
				"error",
				/^['A-Za-z0-9_-]+$/.test(error) ? error : "UNKNOWN",
			);
			const description = url.searchParams.get("error_description");
			if (description)
				target.searchParams.set("error_description", description);
			return Response.redirect(target.href, 302);
		}
		if (path === "/open-api/generate-schema") {
			const current = await readSession(request.headers, database);
			if (
				request.headers.has("authorization") ||
				!current ||
				current.user.directoryDisabled ||
				!isPlatformAdmin(current.user, current.session) ||
				(!current.user.twoFactorEnabled &&
					(await authPolicyRepository(database).read("platform")).policy
						.mfaMode === "required")
			)
				return issuerJSON(
					{
						code: "FORBIDDEN",
						message: "An administrator is required to view the API schema.",
					},
					403,
				);
			const { default: specification } = await import(
				"./platform-api-schema.json"
			);
			const paths = {
				...specification.paths,
				...phoneOperations("apiKeyCookie"),
			};
			if (
				!setting(env, "GOOGLE_CLIENT_ID") ||
				!setting(env, "GOOGLE_CLIENT_SECRET")
			)
				Reflect.deleteProperty(paths, "/one-tap/callback");
			return issuerJSON({
				...specification,
				paths,
				servers: [{ url: endpointBase }],
			});
		}
		if (path === "/verify-password" || path === "/update-session") {
			const caller = request.headers.get("origin");
			if (
				(caller && !trustedOrigins(env).includes(caller)) ||
				(request.headers.has("cookie") && !caller) ||
				request.headers.get("sec-fetch-site") === "cross-site"
			)
				return issuerJSON(
					{ code: "INVALID_ORIGIN", message: "Invalid origin" },
					403,
				);
			const current =
				readLegacyServerSessionBearer(request.headers, signingSecret) ??
				readLegacySessionCookie(
					request.headers,
					cookiePrefix + "session_token",
					signingSecret,
				);
			const input = await readBrowserBody(request);
			return store.transaction(async (client) => {
				const session = current
					? await readPlatformHttpSession(client, current, 0)
					: null;
				if (
					!session ||
					session.expired ||
					session.user.directoryDisabled ||
					session.user.banned
				)
					return issuerJSON(
						{ code: "UNAUTHORIZED", message: "Unauthorized" },
						401,
					);
				if (
					!session.session.impersonatedBy &&
					(!session.user.emailVerified || !session.user.twoFactorEnabled) &&
					(await authPolicyRepository(client).read("platform")).policy
						.mfaMode === "required"
				)
					return issuerJSON(
						{
							code: "FORBIDDEN",
							message:
								"This application requires an already verified account enrolled in MFA.",
						},
						403,
					);
				if (!input || typeof input !== "object" || Array.isArray(input))
					return issuerJSON(
						{
							code: "BODY_MUST_BE_AN_OBJECT",
							message: "Body must be an object",
						},
						400,
					);
				if (path === "/update-session") {
					// All plugin-contributed session fields in the installed platform schema are server-owned.
					for (const field of [
						"activeOrganizationId",
						"activeTeamId",
						"impersonatedBy",
					])
						if (Object.hasOwn(input, field) && Reflect.get(input, field))
							return issuerJSON(
								{
									code: "FIELD_NOT_ALLOWED",
									message: field + " is not allowed to be set",
								},
								400,
							);
					return issuerJSON({ message: "No fields to update" }, 400);
				}
				if (!("password" in input) || typeof input.password !== "string")
					return issuerJSON(
						{ code: "VALIDATION_ERROR", message: "Password is required" },
						400,
					);
				if (input.password.length > defaultAuthPolicy.passwordPolicy.maxLength)
					return issuerJSON(
						{ code: "PASSWORD_TOO_LONG", message: "Password too long" },
						400,
					);
				const {
					rows: [account],
				} = await client.query<{ password: string }>(
					`SELECT password FROM public."account" WHERE "userId"=$1 AND "providerId"='credential' AND password IS NOT NULL LIMIT 1`,
					[session.user.id],
				);
				return account &&
					(await clerkCompatiblePasswords.verify({
						password: input.password,
						hash: account.password,
					}))
					? issuerJSON({ status: true })
					: issuerJSON(
							{ code: "INVALID_PASSWORD", message: "Invalid password" },
							400,
						);
			});
		}
	};
}
