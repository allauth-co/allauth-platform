/** Trusted server settings for an OAuth-protected MCP endpoint. */
export interface AllAuthMcpResourceOptions {
	/** Exact issuer from discovery, either a platform origin or project issuer URL. */
	issuer: string;
	/** Exact public HTTPS tool endpoint, including the path. */
	resource: string;
	/** Dedicated confidential OAuth client linked to this resource. */
	clientId: string;
	clientSecret: string;
	/** Explicit client registrations allowed to bring user grants to the server. */
	allowedClients: readonly string[];
	/** Supported scopes. Each protected operation chooses a nonempty subset. */
	scopes: readonly string[];
	fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

function endpoint(value: string) {
	const url = new URL(value);
	if (
		url.protocol !== "https:" ||
		url.username ||
		url.password ||
		url.hostname.includes("*") ||
		!/^\/[a-zA-Z0-9_./~-]*$/.test(url.pathname) ||
		url.pathname.includes("//") ||
		(value !== url.origin && value !== url.origin + url.pathname)
	)
		throw new TypeError("Use a canonical HTTPS endpoint.");
	return url;
}

function valid(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= 2048 &&
		!/\s/.test(value)
	);
}

/** Advertise OAuth protected resource metadata and check each user grant with AllAuth. */
export function createAllAuthMcpResource(options: AllAuthMcpResourceOptions) {
	const { resource, issuer, clientId, clientSecret } = options;
	const server = endpoint(resource);
	const auth = endpoint(issuer);
	const supported = new Set(options.scopes);
	const allowed = new Set(options.allowedClients);
	if (
		typeof window !== "undefined" ||
		(issuer !== auth.origin &&
			!/^\/api\/(?:projects\/[a-z0-9-]+\/)?auth$/.test(auth.pathname)) ||
		!valid(clientId) ||
		!valid(clientSecret) ||
		!allowed.size ||
		![...allowed].every(valid) ||
		!supported.size ||
		![...supported].every((s) => valid(s) && /^[a-zA-Z0-9:._-]+$/.test(s))
	)
		throw new TypeError(
			"Set the server issuer, credentials, allowed clients and supported scopes.",
		);
	const metadataUrl =
		server.origin +
		"/.well-known/oauth-protected-resource" +
		(server.pathname === "/" ? "" : server.pathname);
	const introspect =
		(issuer === auth.origin ? issuer + "/api/auth" : issuer) +
		"/oauth2/introspect";
	const authorization =
		"Basic " +
		btoa(encodeURIComponent(clientId) + ":" + encodeURIComponent(clientSecret));
	const transport = options.fetch ?? globalThis.fetch;
	return {
		metadataUrl,
		/** Serve publicly on GET at metadataUrl. */
		metadata: () =>
			Response.json({
				resource,
				authorization_servers: [issuer],
				scopes_supported: [...supported],
				bearer_methods_supported: ["header"],
			}),
		/** Stop on a response. Only the success branch carries the verified subject. */
		async authorize(request: Request, required: readonly string[]) {
			if (
				!Array.isArray(required) ||
				!required.length ||
				!required.every((s) => supported.has(s))
			)
				throw new TypeError("Require a nonempty set of supported tool scopes.");
			const scopes = [...new Set(required)];
			const reject = (status: number, error?: string) => {
				const headers = new Headers({ "cache-control": "no-store" });
				if (status === 401 || status === 403)
					headers.set(
						"www-authenticate",
						'Bearer resource_metadata="' +
							metadataUrl +
							'", scope="' +
							scopes.join(" ") +
							'"' +
							(error ? ', error="' + error + '"' : ""),
					);
				return {
					ok: false as const,
					response: new Response(null, { status, headers }),
				};
			};
			if (request.url !== server.href) return reject(400);
			const header = request.headers.get("authorization");
			if (!header) return reject(401);
			const token =
				header.length <= 16400 &&
				/^Bearer ([a-zA-Z0-9._~+/-]+=*)$/i.exec(header)?.[1];
			if (!token || token.length > 16384 || request.headers.has("dpop"))
				return reject(401, "invalid_token");
			let grant: unknown;
			try {
				const response = await transport(introspect, {
					method: "POST",
					headers: {
						authorization,
						"content-type": "application/x-www-form-urlencoded",
					},
					body: new URLSearchParams({ token, token_type_hint: "access_token" }),
					credentials: "omit",
					redirect: "error",
					cache: "no-store",
					signal: AbortSignal.timeout(5000),
				});
				if (!response.ok || response.redirected) return reject(503);
				grant = await response.json();
			} catch {
				return reject(503);
			}
			if (!grant || typeof grant !== "object" || Array.isArray(grant))
				return reject(503);
			const g = grant as Record<string, unknown>;
			const now = Math.floor(Date.now() / 1000);
			if (
				g.active !== true ||
				g.token_type !== "Bearer" ||
				g.cnf !== undefined ||
				g.iss !== issuer ||
				!valid(g.sub) ||
				!valid(g.sid) ||
				!valid(g.client_id) ||
				!allowed.has(g.client_id) ||
				g.azp !== g.client_id ||
				!(
					g.aud === resource ||
					(Array.isArray(g.aud) &&
						g.aud.every(valid) &&
						g.aud.includes(resource))
				) ||
				typeof g.exp !== "number" ||
				!Number.isSafeInteger(g.exp) ||
				g.exp <= now ||
				typeof g.iat !== "number" ||
				!Number.isSafeInteger(g.iat) ||
				g.iat > now + 5 ||
				g.iat >= g.exp ||
				typeof g.scope !== "string"
			)
				return reject(401, "invalid_token");
			const granted = new Set(g.scope.split(" "));
			if (!scopes.every((s) => granted.has(s)))
				return reject(403, "insufficient_scope");
			return {
				ok: true as const,
				subject: g.sub,
				clientId: g.client_id,
				scopes,
			};
		},
	};
}
