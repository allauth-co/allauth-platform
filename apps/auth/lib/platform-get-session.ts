import type { Pool, PoolClient } from "pg";
import type { AuthPolicy } from "./auth-policy/policy";
import { createAuthenticatedActivityCollector } from "./control/analytics-activity";
import type { createPlatformSessionRevocation } from "./platform-issuer-logout";
import type { createPlatformSessionCookies } from "./platform-session-cookies";
import type { createPlatformSessionIssuer } from "./platform-session-issuance";
import { postgresDatabase } from "./postgres-database";
import {
	readLegacyServerSessionBearer,
	readLegacySessionCookie,
} from "./projects/legacy-session-cookie";
import type { createOwnedPendingMfa } from "./projects/owned-mfa";
import type {
	ProjectSession,
	ProjectUser,
} from "./projects/owned-project-engine-store";
import { projectUserResponse } from "./projects/owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "./projects/owned-project-native-admission";

interface SessionRow {
	session: ProjectSession & { token: string };
	user: ProjectUser & { banReason: string | null; banExpires: string | null };
	expired: boolean;
	refreshDue: boolean;
}

interface Options {
	database: Pool;
	signingSecret: string;
	cookiePrefix: string;
	cookies: ReturnType<typeof createPlatformSessionCookies>;
	sessions: ReturnType<typeof createPlatformSessionIssuer>;
	mfa: ReturnType<typeof createOwnedPendingMfa>;
	revocation: ReturnType<typeof createPlatformSessionRevocation>;
	readPolicy(): Promise<AuthPolicy>;
	trustedIP(request: Request): string | null;
}

/** Lock a platform session and project only public fields plus authorization flags. */
export async function readPlatformHttpSession(
	client: PoolClient,
	token: string,
	window: number,
) {
	const result = await client.query<SessionRow>(
		`SELECT row_to_json(principal) AS "user", row_to_json(stored) AS session,
			 stored."expiresAt" <= statement_timestamp() AS expired,
			 stored."expiresAt" <= statement_timestamp() + $2::integer * interval '1 second' AS "refreshDue"
		 FROM (SELECT id, token, "userId", "expiresAt", "createdAt", "updatedAt", "ipAddress", "userAgent",
			 "activeOrganizationId", "activeTeamId", "impersonatedBy" FROM public."session" WHERE token=$1 FOR UPDATE) stored
		 JOIN LATERAL (SELECT id, name, email, "emailVerified", image, "createdAt", "updatedAt", role, banned,
			 "banReason", "banExpires", "twoFactorEnabled", "isAnonymous", "directoryDisabled", "publicMetadata", username, "displayUsername"
			 FROM public."user" WHERE id=stored."userId") principal ON true`,
		[token, window],
	);
	return result.rows[0];
}

/** Serialize the installed session and user dates with the SDK's existing precision. */
export function platformHttpSessionResponse({ session, user }: SessionRow) {
	return {
		session: {
			...session,
			createdAt: new Date(session.createdAt),
			updatedAt: new Date(session.updatedAt),
			expiresAt: new Date(session.expiresAt),
		},
		user: {
			...projectUserResponse(user),
			banReason: user.banReason,
			banExpires: user.banExpires && new Date(user.banExpires),
		},
	};
}

/** Read and renew the existing platform session and return its public HTTP representation. */
export function createPlatformGetSession(options: Options) {
	const { cookiePrefix, sessions, signingSecret, revocation } = options;
	const activity = createAuthenticatedActivityCollector(
		postgresDatabase(options.database).db,
		"public",
	);
	const main = cookiePrefix + "session_token";
	const cache = cookiePrefix + "session_data";

	return async function getSession(request: Request) {
		const headers = new Headers({
			"cache-control": "no-store",
			pragma: "no-cache",
		});
		const json = (value: unknown, status = 200) =>
			Response.json(value, { status, headers });
		const token =
			readLegacyServerSessionBearer(request.headers, signingSecret) ??
			readLegacySessionCookie(request.headers, main, signingSecret);
		const policy = token ? await options.readPolicy() : undefined;
		const names = new Set(
			(request.headers.get("cookie") ?? "")
				.split(";")
				.map((pair) => pair.split("=", 1)[0]!.trim()),
		);
		const cacheNames = [...names].filter(
			(name) =>
				name === cache ||
				(name.startsWith(cache + ".") &&
					/^(0|[1-9]\d*)$/.test(name.slice(cache.length + 1))),
		);
		const result = await revocation.transaction(async (client) => {
			const denied = await admitOwnedProjectNativeRoute(
				client,
				options.trustedIP(request),
				"/get-session",
				{ max: 100, windowMs: 60_000 },
			);
			if (denied) return { response: denied };
			if (request.method !== "GET")
				return {
					response: json(
						{
							code: "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED",
							message:
								"POST method requires deferSessionRefresh to be enabled in session config",
						},
						405,
					),
				};
			let row: SessionRow | undefined;
			const lifetime = policy?.sessionExpiresInSeconds ?? 0;
			if (token && policy) {
				// Multi-session cleanup can lock more than one row. Always lock them in stable order.
				await client.query(
					'SELECT u.id FROM public."user" u JOIN public."session" s ON s."userId"=u.id WHERE s.token=$1 FOR UPDATE OF u',
					[token],
				);
				const devices = options.cookies.devices(request.headers);
				if (devices.size)
					await client.query(
						'SELECT id FROM public."session" WHERE token=ANY($1::text[]) ORDER BY id FOR UPDATE',
						[[token, ...devices.values()]],
					);
				row = await readPlatformHttpSession(
					client,
					token,
					lifetime - Math.min(86400, Math.floor(lifetime / 2)),
				);
				if (row?.expired) {
					await revocation.revokeSession(
						client,
						row.session,
						"/get-session",
						row.user.id,
					);
					row = undefined;
				}
			}
			if (
				row &&
				policy?.mfaMode === "required" &&
				!row.session.impersonatedBy &&
				(!row.user.emailVerified || !row.user.twoFactorEnabled)
			) {
				return {
					response: json(
						{
							code: "FORBIDDEN",
							message:
								"This application requires an already verified account enrolled in MFA.",
						},
						403,
					),
				};
			}
			const clear = new Set(cacheNames);
			if (!row && token)
				for (const key of [main, cache, cookiePrefix + "dont_remember"])
					clear.add(key);
			for (const name of clear)
				headers.append(
					"set-cookie",
					sessions.expire(name.slice(cookiePrefix.length)),
				);
			if (!row) return { response: json(null) };
			const { session, user } = row;
			const remember = readLegacySessionCookie(
				request.headers,
				cookiePrefix + "dont_remember",
				signingSecret,
			);
			if (
				row.refreshDue &&
				!session.impersonatedBy &&
				!remember &&
				!new URL(request.url).searchParams.get("disableRefresh")
			) {
				if (user.twoFactorEnabled) {
					const trust = await options.mfa.rotateTrustedDevice(
						client,
						user.id,
						request.headers,
					);
					if (trust.setCookie) headers.append("set-cookie", trust.setCookie);
					if (!trust.trusted) {
						const challenge = await options.mfa.issue(client, user.id);
						if (!challenge)
							return {
								response: json(
									{
										code: "FORBIDDEN",
										message: "Two-factor authentication is unavailable.",
									},
									403,
								),
							};
						await revocation.revokeSession(
							client,
							session,
							"/get-session",
							user.id,
						);
						headers.append("set-cookie", sessions.expire("session_token"));
						headers.append("set-cookie", sessions.expire("session_data"));
						headers.append("set-cookie", challenge.setCookie);
						return {
							response: json({
								twoFactorRedirect: true,
								twoFactorMethods: challenge.twoFactorMethods,
							}),
						};
					}
				}
				const updated = await client.query<{
					expiresAt: Date;
					updatedAt: Date;
				}>(
					`UPDATE public."session" SET "expiresAt"=statement_timestamp()+$2::integer * interval '1 second',
					 "updatedAt"=statement_timestamp() WHERE id=$1 RETURNING "expiresAt","updatedAt"`,
					[session.id, lifetime],
				);
				session.expiresAt = updated.rows[0]!.expiresAt.toISOString();
				session.updatedAt = updated.rows[0]!.updatedAt.toISOString();
				options.cookies.issue(request, headers, session.token, lifetime);
				await options.cookies.syncDevice(
					client,
					request,
					headers,
					session,
					lifetime,
					"/get-session",
				);
			}
			return {
				response: json(platformHttpSessionResponse(row)),
				session,
			};
		});
		if (result.session) await activity.session(result.session, 2);
		return result.response;
	};
}
