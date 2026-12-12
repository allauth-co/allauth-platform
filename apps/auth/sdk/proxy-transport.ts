const encoder = new TextEncoder();
const hex = (buffer: ArrayBuffer) =>
	Array.from(new Uint8Array(buffer), (byte) =>
		byte.toString(16).padStart(2, "0"),
	).join("");

/** Digest exact bytes using the same encoding as the project and broker verifiers. */
export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>) {
	return hex(await crypto.subtle.digest("SHA-256", bytes));
}

/** Match strict decimal IPv4 or an unbracketed IPv6 literal, including a scoped host address. */
export function isProxyIP(value: string) {
	if (typeof value !== "string") return false;
	if (!value.includes(":")) {
		const parts = value.split(".");
		return (
			parts.length === 4 &&
			parts.every(
				(part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255,
			)
		);
	}
	const [literal, scope, extra] = value.split("%");
	if (
		!literal?.includes(":") ||
		!/^[A-Fa-f0-9:.]+$/.test(literal) ||
		extra !== undefined ||
		(scope !== undefined && !/^[A-Za-z0-9.:-]+$/.test(scope))
	)
		return false;
	if (literal.includes(".")) {
		// URL parsers can normalize legacy numeric addresses. Require an exact dotted quartet.
		const suffix = literal.slice(literal.lastIndexOf(":") + 1);
		if (!isProxyIP(suffix)) return false;
	}
	try {
		return new URL(`https://[${literal}]/`).hostname.startsWith("[");
	} catch {
		return false;
	}
}

/** Sign the exact origin, request target and transmitted bytes on all server runtimes. */
export async function signProxyRequest(
	headers: Headers,
	secret: string,
	target: URL,
	method: "GET" | "POST",
	origin: string,
	ip: string,
	bytes: Uint8Array<ArrayBuffer>,
) {
	if (ip && !isProxyIP(ip)) throw new Error("Invalid hosting provider address");
	const timestamp = String(Math.floor(Date.now() / 1000));
	const key = await crypto.subtle.importKey(
		"raw",
		encoder.encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const message = [
		timestamp,
		method,
		target.pathname + target.search,
		origin,
		ip,
		await sha256Hex(bytes),
	].join("\n");
	const signature = await crypto.subtle.sign(
		"HMAC",
		key,
		encoder.encode(message),
	);
	headers.set("allauth-proxy-timestamp", timestamp);
	headers.set("allauth-proxy-origin", origin);
	headers.set("allauth-proxy-ip", ip);
	headers.set("allauth-proxy-signature", hex(signature));
}

/** Fetch and Workers expose repeated Set-Cookie fields through different native APIs. */
export function responseCookies(headers: Headers) {
	if (!headers.has("set-cookie")) return [];
	const worker = headers as Headers & { getAll?: (name: string) => string[] };
	const cookies = headers.getSetCookie?.() ?? worker.getAll?.("Set-Cookie");
	if (!cookies)
		throw new Error("This runtime cannot read separate Set-Cookie fields.");
	return cookies;
}
