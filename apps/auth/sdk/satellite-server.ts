import { sha256Hex } from "./proxy-transport";

/** Opt two or more HTTPS applications in one project into explicit browser handoff. */
export interface AllAuthSatelliteOptions {
	/** Exact registered project primary origin. */
	primaryOrigin: string;
	/** Explicitly trusted registered apps allowed to receive the same session. */
	satelliteOrigins: readonly string[];
	/** Fixed local destination on this satellite, defaulting to /. */
	returnPath?: string;
}

type Exchange = (
	request: Request,
	body: object,
	cookie: string,
) => Promise<Response>;
const path = "/api/allauth/satellite/";
const token = /^[a-f0-9]{64}$/;
const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) =>
	Array.from(bytes, (n) => n.toString(16).padStart(2, "0")).join("");
const origin = (value: string) => {
	const url = new URL(value);
	if (url.protocol !== "https:" || url.origin !== value || value.includes("*"))
		throw new TypeError("Use exact HTTPS satellite origins.");
	return value;
};
function reply(status: number, location?: string) {
	const headers = new Headers({
		"cache-control": "no-store",
		"referrer-policy": "no-referrer",
		"content-security-policy": "default-src 'none'; frame-ancestors 'none'",
		"x-frame-options": "DENY",
	});
	if (location) headers.set("location", location);
	return new Response(null, { status, headers });
}
function cookie(request: Request, name: string) {
	const matches = (request.headers.get("cookie") ?? "")
		.split(";")
		.map((x) => x.trim())
		.filter((x) => x.startsWith(name + "="));
	return matches.length === 1
		? matches[0]!.slice(name.length + 1)
		: matches.length
			? null
			: undefined;
}

/** Bind the initiating browser to both endpoints without putting its session or verifier in a URL. */
export function createSatelliteRoutes(
	app: URL,
	project: string,
	proxySecret: string,
	options: AllAuthSatelliteOptions,
	exchange: Exchange,
	cookies: (response: Response) => string[],
) {
	const primary = origin(options.primaryOrigin);
	const targets = new Set(options.satelliteOrigins.map(origin));
	const here = app.origin;
	const destination = new URL(options.returnPath ?? "/", here);
	if (
		!targets.size ||
		targets.size > 10 ||
		targets.has(primary) ||
		(here !== primary && !targets.has(here)) ||
		destination.origin !== here ||
		destination.username ||
		destination.password ||
		destination.pathname.startsWith(path) ||
		destination.href !== here + (options.returnPath ?? "/")
	)
		throw new TypeError(
			"Check the primary, satellite origins and fixed local return path.",
		);
	const stateName = "__Host-allauth-" + project + "-satellite";
	const sessionName = "__Secure-allauth_project_" + project + ".session_token";
	const signingKey = crypto.subtle.importKey(
		"raw",
		encoder.encode(proxySecret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign", "verify"],
	);
	const message = (target: string, time: string, challenge: string) =>
		encoder.encode(
			JSON.stringify([
				"allauth-satellite-v1",
				project,
				primary,
				target,
				time,
				challenge,
			]),
		);
	const stateCookie = (value: string) =>
		stateName +
		"=" +
		value +
		"; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=" +
		(value ? 90 : 0);
	return async (request: Request, endpoint: string) => {
		const url = new URL(request.url);
		if (
			url.origin !== here ||
			url.search ||
			url.hash ||
			url.pathname !== "/api/allauth/" + endpoint ||
			request.headers.has("authorization") ||
			!["", "document"].includes(request.headers.get("sec-fetch-dest") ?? "")
		)
			return reply(403);
		const session = cookie(request, sessionName);
		const [, route, ...params] = endpoint.split("/");
		if (
			route === "start" &&
			here !== primary &&
			request.method === "POST" &&
			!params.length
		) {
			if (request.headers.get("origin") !== here || session !== undefined)
				return reply(403);
			const verifier = hex(crypto.getRandomValues(new Uint8Array(32)));
			const challenge = await sha256Hex(encoder.encode(verifier));
			const time = String(Date.now());
			const mac = hex(
				new Uint8Array(
					await crypto.subtle.sign(
						"HMAC",
						await signingKey,
						message(here, time, challenge),
					),
				),
			);
			const result = reply(
				303,
				primary +
					path +
					"authorize/" +
					[await sha256Hex(encoder.encode(here)), time, challenge, mac].join(
						"/",
					),
			);
			result.headers.append("set-cookie", stateCookie(verifier));
			return result;
		}
		if (request.method !== "GET") return reply(403);
		if (
			route === "authorize" &&
			here === primary &&
			session &&
			params.length === 4
		) {
			const [id, time, challenge, mac] = params;
			if (
				!id ||
				!time ||
				!challenge ||
				!mac ||
				!token.test(id) ||
				!token.test(challenge) ||
				!token.test(mac) ||
				!/^\d{13}$/.test(time) ||
				Math.abs(Date.now() - Number(time)) > 60000
			)
				return reply(403);
			for (const target of targets) {
				if ((await sha256Hex(encoder.encode(target))) !== id) continue;
				const signature = Uint8Array.from(mac.match(/../g)!, (n) =>
					Number.parseInt(n, 16),
				);
				if (
					!(await crypto.subtle.verify(
						"HMAC",
						await signingKey,
						signature,
						message(target, time, challenge),
					))
				)
					return reply(403);
				const response = await exchange(
					request,
					{ action: "issue", target, challenge },
					sessionName + "=" + session,
				);
				if (!response.ok) return reply(403);
				const data: unknown = await response.json();
				if (
					!data ||
					typeof data !== "object" ||
					!("code" in data) ||
					typeof data.code !== "string" ||
					!token.test(data.code)
				)
					return reply(403);
				return reply(303, target + path + "complete/" + data.code);
			}
		}
		if (
			route === "complete" &&
			here !== primary &&
			session === undefined &&
			params.length === 1
		) {
			const verifier = cookie(request, stateName);
			const code = params[0];
			if (!verifier || !token.test(verifier) || !code || !token.test(code))
				return reply(403);
			const response = await exchange(
				request,
				{ action: "redeem", code, verifier },
				"",
			);
			if (!response.ok) return reply(403);
			const issued = cookies(response).filter(
				(value) =>
					value.startsWith(sessionName + "=") ||
					value.startsWith(
						"__Secure-allauth_project_" + project + ".dont_remember=",
					),
			);
			if (
				issued.filter(
					(c) =>
						c.startsWith(sessionName + "=") &&
						!c.startsWith(sessionName + "=;"),
				).length !== 1 ||
				issued.some(
					(c) =>
						!(/;\s*HttpOnly(?:;|$)/i.test(c) && /;\s*Secure(?:;|$)/i.test(c)),
				)
			)
				return reply(403);
			const result = reply(303, destination.href);
			result.headers.append("set-cookie", stateCookie(""));
			for (const c of issued) result.headers.append("set-cookie", c);
			return result;
		}
		return reply(403);
	};
}
