import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthPolicy } from "./auth-policy/policy";
import {
	platformHttpSessionResponse,
	readPlatformHttpSession,
} from "./platform-get-session";
import type { createPlatformSessionRevocation } from "./platform-issuer-logout";
import type { createPlatformSessionCookies } from "./platform-session-cookies";
import type { createPlatformSessionIssuer } from "./platform-session-issuance";
import {
	readLegacyServerSessionBearer,
	readLegacySessionCookie,
} from "./projects/legacy-session-cookie";
import { recordOwnedProjectEvent } from "./projects/owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "./projects/owned-project-native-admission";

const methods = new Map([
	["/list-sessions", "GET"],
	["/multi-session/list-device-sessions", "GET"],
	["/multi-session/set-active", "POST"],
	["/multi-session/revoke", "POST"],
	["/revoke-sessions", "POST"],
	["/revoke-other-sessions", "POST"],
	["/revoke-session", "POST"],
	["/sign-out", "POST"],
]);
const eventTypes: Record<string, string> = {
	"/revoke-sessions": "session.revoked-all",
	"/revoke-other-sessions": "session.revoked-others",
	"/revoke-session": "session.revoked",
};
type StoredSession = { id: string; token: string; userId: string };
type SessionRow = NonNullable<
	Awaited<ReturnType<typeof readPlatformHttpSession>>
>;

interface Options {
	cookiePrefix: string;
	cookies: ReturnType<typeof createPlatformSessionCookies>;
	signingSecret: string;
	sessions: ReturnType<typeof createPlatformSessionIssuer>;
	revocation: ReturnType<typeof createPlatformSessionRevocation>;
	trustedOrigins: readonly string[];
	trustedIP(request: Request): string | null;
	readBody(request: Request): Promise<unknown>;
	readPolicy(): Promise<AuthPolicy>;
	clearBrowserSession(headers: Headers, request: Request): void;
}

/** Keep device selection and self-service revocation on the admitted platform writer. */
export function createPlatformSessionManagement(options: Options) {
	const { sessions, revocation, signingSecret, cookiePrefix } = options;
	const main = cookiePrefix + "session_token";
	function issueCookie(
		request: Request,
		headers: Headers,
		token: string,
		age: number,
	) {
		const forget = readLegacySessionCookie(
			request.headers,
			cookiePrefix + "dont_remember",
			signingSecret,
		);
		options.cookies.issue(request, headers, token, forget ? undefined : age);
	}
	async function deviceSessions(
		client: PoolClient,
		cookies: Map<string, string>,
		policy: AuthPolicy,
	) {
		const result = new Map<string, SessionRow>();
		for (const token of cookies.values()) {
			const row = await readPlatformHttpSession(client, token, 0);
			if (
				row &&
				!row.expired &&
				!row.user.banned &&
				!row.user.directoryDisabled &&
				(policy.mfaMode !== "required" ||
					(row.user.emailVerified && row.user.twoFactorEnabled))
			)
				result.set(token, row);
		}
		return result;
	}

	return async (
		path: string,
		request: Request,
	): Promise<Response | undefined> => {
		const method = methods.get(path);
		if (!method) return;
		const headers = new Headers({
			"cache-control": "no-store",
			pragma: "no-cache",
		});
		const json = (value: unknown, status = 200) =>
			Response.json(value, { status, headers });
		const error = (status: number, code: string, message: string) =>
			json({ code, message }, status);
		const browserOnly =
			path.startsWith("/multi-session/") || path === "/sign-out";
		const bearer = browserOnly
			? null
			: readLegacyServerSessionBearer(request.headers, signingSecret);
		const token =
			bearer ?? readLegacySessionCookie(request.headers, main, signingSecret);
		const allDevices = options.cookies.devices(request.headers);
		const devices = new Map(
			[...allDevices].filter(
				(entry): entry is [string, string] => entry[1] !== null,
			),
		);
		const policy = await options.readPolicy();
		const lifetime = policy.sessionExpiresInSeconds;
		const write = method === "POST";
		const caller = request.headers.get("origin");
		const source =
			caller === "null" &&
			request.headers.get("sec-fetch-site") === "same-origin"
				? new URL(request.url).origin
				: caller ||
					(URL.canParse(request.headers.get("referer") ?? "")
						? new URL(request.headers.get("referer")!).origin
						: null);
		if (request.method !== method)
			return new Response(null, { status: 405, headers });
		if (
			request.headers.get("sec-fetch-site") === "cross-site" ||
			(source && !options.trustedOrigins.includes(source))
		)
			return error(403, "INVALID_ORIGIN", "Invalid origin");
		if (
			write &&
			!source &&
			(request.headers.has("cookie") || path === "/sign-out")
		)
			return error(403, "MISSING_OR_NULL_ORIGIN", "Missing or null Origin");
		if (browserOnly && request.headers.has("authorization") && write)
			return error(
				403,
				"FORBIDDEN",
				"Use your signed-in browser session for this action.",
			);
		const body =
			path === "/revoke-session" ||
			path === "/multi-session/revoke" ||
			path === "/multi-session/set-active"
				? await options.readBody(request)
				: undefined;
		const value =
			path === "/revoke-session"
				? z.object({ token: z.string() }).safeParse(body).data?.token
				: z.object({ sessionToken: z.string() }).safeParse(body).data
						?.sessionToken;

		return revocation.transaction(async (client) => {
			const denied = await admitOwnedProjectNativeRoute(
				client,
				options.trustedIP(request),
				path,
				{ max: 100, windowMs: 60000 },
			);
			if (denied) return denied;
			const proofs = [
				...new Set([...(token ? [token] : []), ...devices.values()]),
			];
			if (proofs.length) {
				await client.query(
					'SELECT u.id FROM public."user" u WHERE EXISTS (SELECT 1 FROM public."session" s WHERE s.token=ANY($1::text[]) AND s."userId"=u.id) ORDER BY u.id FOR UPDATE',
					[proofs],
				);
				await client.query(
					'SELECT id FROM public."session" WHERE token=ANY($1::text[]) ORDER BY id FOR UPDATE',
					[proofs],
				);
			}
			const current = token
				? await readPlatformHttpSession(
						client,
						token,
						lifetime - Math.min(86400, Math.floor(lifetime / 2)),
					)
				: undefined;
			if (path === "/sign-out") {
				const { rows } = await client.query<StoredSession>(
					'SELECT id,token,"userId" FROM public."session" WHERE token=ANY($1::text[]) ORDER BY id',
					[proofs],
				);
				for (const row of rows)
					await revocation.revokeSession(client, row, path, null);
				const principal = current && !current.expired ? current : null;
				await recordOwnedProjectEvent(client, {
					type: "session.signed-out",
					outcome: "success",
					actorId: principal?.user.id,
					userId: principal?.user.id,
					targetId: principal?.session.id,
					metadata: { path },
				});
				options.clearBrowserSession(headers, request);
				for (const name of allDevices.keys())
					headers.append(
						"set-cookie",
						sessions.expire(name.slice(cookiePrefix.length)),
					);
				return json({ success: true });
			}
			if (path.startsWith("/multi-session/")) {
				const live = await deviceSessions(client, devices, policy);
				if (path === "/multi-session/list-device-sessions") {
					const distinct = new Map<string, SessionRow>();
					for (const row of live.values())
						if (!distinct.has(row.user.id)) distinct.set(row.user.id, row);
					return json([...distinct.values()].map(platformHttpSessionResponse));
				}
				if (value === undefined)
					return error(400, "VALIDATION_ERROR", "A session token is required.");
				if (
					path === "/multi-session/revoke" &&
					(!current ||
						current.expired ||
						current.user.banned ||
						current.user.directoryDisabled)
				)
					return error(401, "UNAUTHORIZED", "Unauthorized");
				if (
					path === "/multi-session/revoke" &&
					current &&
					!current.session.impersonatedBy &&
					policy.mfaMode === "required" &&
					(!current.user.emailVerified || !current.user.twoFactorEnabled)
				)
					return error(
						403,
						"FORBIDDEN",
						"This application requires an already verified account enrolled in MFA.",
					);
				const name = options.cookies.deviceName(value);
				if (devices.get(name) !== value)
					return error(401, "INVALID_SESSION_TOKEN", "Invalid session token");
				const row = live.get(value);
				if (path === "/multi-session/set-active") {
					if (!row) {
						headers.append(
							"set-cookie",
							sessions.expire(name.slice(cookiePrefix.length)),
						);
						return error(401, "INVALID_SESSION_TOKEN", "Invalid session token");
					}
					issueCookie(request, headers, value, lifetime);
					return json(platformHttpSessionResponse(row));
				}
				const target = row ?? (await readPlatformHttpSession(client, value, 0));
				if (target)
					await revocation.revokeSession(
						client,
						target.session,
						path,
						current!.user.id,
					);
				headers.append(
					"set-cookie",
					sessions.expire(name.slice(cookiePrefix.length)),
				);
				if (current!.session.token === value) {
					live.delete(value);
					const next = live.keys().next().value;
					if (next) issueCookie(request, headers, next, lifetime);
					else options.clearBrowserSession(headers, request);
				}
				return json({ status: true });
			}
			if (
				!current ||
				current.expired ||
				current.user.banned ||
				current.user.directoryDisabled
			) {
				if (current?.expired)
					await revocation.revokeSession(
						client,
						current.session,
						path,
						current.user.id,
					);
				if (!current || current.expired) {
					if (token) options.clearBrowserSession(headers, request);
				}
				if (eventTypes[path])
					await recordOwnedProjectEvent(client, {
						type: eventTypes[path]!,
						outcome: "failure",
						metadata: { path, errorCode: "UNAUTHORIZED" },
					});
				return error(401, "UNAUTHORIZED", "Unauthorized");
			}
			if (
				!current.session.impersonatedBy &&
				policy.mfaMode === "required" &&
				(!current.user.emailVerified || !current.user.twoFactorEnabled)
			)
				return error(
					403,
					"FORBIDDEN",
					"This application requires an already verified account enrolled in MFA.",
				);
			if (
				path === "/list-sessions" &&
				Date.now() - new Date(current.session.createdAt).getTime() >= 86400_000
			)
				return error(403, "SESSION_NOT_FRESH", "Session is not fresh");
			if (current.session.impersonatedBy)
				return error(
					403,
					"FORBIDDEN",
					"Session management requires your own account.",
				);
			if (
				current.refreshDue &&
				!new URL(request.url).searchParams.get("disableRefresh") &&
				!readLegacySessionCookie(
					request.headers,
					cookiePrefix + "dont_remember",
					signingSecret,
				)
			) {
				await client.query(
					'UPDATE public."session" SET "expiresAt"=statement_timestamp()+$2::integer*interval \'1 second\',"updatedAt"=statement_timestamp() WHERE id=$1',
					[current.session.id, lifetime],
				);
				issueCookie(request, headers, current.session.token, lifetime);
			}
			if (path === "/list-sessions") {
				const { rows } = await client.query(
					'SELECT id, token, "userId", "createdAt", "expiresAt", "updatedAt", "ipAddress", "userAgent", "activeOrganizationId", "activeTeamId", "impersonatedBy" FROM public."session" WHERE "userId"=$1 AND "expiresAt">statement_timestamp() ORDER BY "createdAt" DESC,id',
					[current.user.id],
				);
				return json(rows);
			}
			if (path === "/revoke-session" && value === undefined)
				return error(400, "VALIDATION_ERROR", "A session token is required.");
			const selected = await client.query<StoredSession>(
				`SELECT id,token,"userId" FROM public."session" WHERE "userId"=$1 AND ($2::text IS NULL OR token=$2)
				 AND (NOT $3 OR (id<>$4 AND "expiresAt">statement_timestamp())) ORDER BY id FOR UPDATE`,
				[
					current.user.id,
					value ?? null,
					path === "/revoke-other-sessions",
					current.session.id,
				],
			);
			for (const session of selected.rows)
				await revocation.revokeSession(client, session, path, current.user.id);
			await recordOwnedProjectEvent(client, {
				type: eventTypes[path]!,
				outcome: "success",
				actorId: current.user.id,
				userId: current.user.id,
				metadata: { path },
			});
			return json({ status: true });
		});
	};
}
