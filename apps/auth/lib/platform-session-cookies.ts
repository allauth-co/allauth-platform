import type { PoolClient } from "pg";
import { isServerTokenRequest } from "./features/helpers";
import type { createPlatformSessionRevocation } from "./platform-issuer-logout";
import type { createPlatformSessionIssuer } from "./platform-session-issuance";
import { readLegacySessionCookie } from "./projects/legacy-session-cookie";

type Stored = { id: string; token: string; userId: string };
interface Options {
	cookiePrefix: string;
	signingSecret: string;
	sessions: ReturnType<typeof createPlatformSessionIssuer>;
	revocation: ReturnType<typeof createPlatformSessionRevocation>;
}

/** Bind signed session and device cookies to the exact platform namespace. */
export function createPlatformSessionCookies(options: Options) {
	const { cookiePrefix, sessions, signingSecret, revocation } = options;
	const main = cookiePrefix + "session_token";
	const multi = main + "_multi-";
	const deviceName = (token: string) => multi + token.toLowerCase();

	function devices(headers: Headers) {
		const cookies = new Map<string, string | null>();
		for (const pair of (headers.get("cookie") ?? "").split(";")) {
			const name = pair.split("=", 1)[0]!.trim();
			if (!name.startsWith(multi) || cookies.has(name)) continue;
			const token = readLegacySessionCookie(headers, name, signingSecret);
			cookies.set(name, token && name === deviceName(token) ? token : null);
		}
		return cookies;
	}

	function tokenHeader(request: Request, headers: Headers, signed: string) {
		if (
			!isServerTokenRequest(request.headers) ||
			request.headers.has("allauth-proxy-signature")
		)
			return;
		headers.set("set-auth-token", decodeURIComponent(signed));
		const exposed = new Set(
			(headers.get("access-control-expose-headers") ?? "")
				.split(",")
				.map((name) => name.trim())
				.filter(Boolean),
		);
		exposed.add("set-auth-token");
		headers.set("access-control-expose-headers", [...exposed].join(", "));
	}

	function issue(
		request: Request,
		headers: Headers,
		token: string,
		age?: number,
	) {
		const cookie = sessions.cookie("session_token", token, age);
		headers.append("set-cookie", cookie);
		tokenHeader(
			request,
			headers,
			cookie.slice(main.length + 1).split(";", 1)[0]!,
		);
	}

	async function syncDevice(
		client: PoolClient,
		request: Request,
		headers: Headers,
		current: Stored,
		lifetime: number,
		path: string,
	) {
		const name = deviceName(current.token);
		const jar = devices(request.headers);
		if (jar.get(name) === current.token) return;
		let count = jar.size;
		const { rows } = await client.query<Stored>(
			'SELECT id,token,"userId" FROM public."session" WHERE token=ANY($1::text[]) AND token<>$2 AND "userId"=$3 ORDER BY id FOR UPDATE',
			[[...jar.values()].filter(Boolean), current.token, current.userId],
		);
		for (const prior of rows) {
			await revocation.revokeSession(client, prior, path, current.userId);
			headers.append(
				"set-cookie",
				sessions.expire(deviceName(prior.token).slice(cookiePrefix.length)),
			);
			count--;
		}
		if (jar.has(name) || count < 5)
			headers.append(
				"set-cookie",
				sessions.cookie(
					name.slice(cookiePrefix.length),
					current.token,
					lifetime,
				),
			);
	}

	async function complete(
		request: Request,
		response: Response,
		lifetime: () => Promise<number>,
	) {
		const set = response.headers
			.getSetCookie()
			.findLast((value) => value.startsWith(main + "="));
		if (!set || !set.slice(main.length + 1).split(";", 1)[0]) return response;
		const pair = set.split(";", 1)[0]!;
		const token = readLegacySessionCookie(
			new Headers({ cookie: pair }),
			main,
			signingSecret,
		);
		if (!token) return response;
		const headers = new Headers(response.headers);
		tokenHeader(request, headers, pair.slice(main.length + 1));
		const age = await lifetime();
		const path = new URL(request.url).pathname.slice("/api/auth".length);
		await revocation.transaction(async (client) => {
			const locked = await client.query(
				'SELECT u.id FROM public."user" u JOIN public."session" s ON s."userId"=u.id WHERE s.token=$1 FOR UPDATE OF u',
				[token],
			);
			if (!locked.rowCount) return;
			const { rows } = await client.query<Stored>(
				'SELECT id,token,"userId" FROM public."session" WHERE token=$1 AND "expiresAt">statement_timestamp() FOR UPDATE',
				[token],
			);
			if (rows[0])
				await syncDevice(client, request, headers, rows[0], age, path);
		});
		return new Response(response.body, {
			status: response.status,
			statusText: response.statusText,
			headers,
		});
	}

	return { devices, deviceName, issue, syncDevice, complete };
}
