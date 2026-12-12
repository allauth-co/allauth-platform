import { describe, expect, it, vi } from "vitest";
import { createAllAuthMcpResource } from "./index";

const resource = "https://tools.example.test/mcp";
const issuer = "https://issuer.example.test";
const options = {
	resource,
	issuer,
	clientId: "tools",
	clientSecret: "fixture-secret",
	allowedClients: ["known"],
	scopes: ["profile", "email"],
};
const call = (token?: string) =>
	new Request(resource, {
		headers: token
			? { authorization: "Bearer " + token, cookie: "ignore=me" }
			: {},
	});
const now = Math.floor(Date.now() / 1000);
const grant = {
	active: true,
	token_type: "Bearer",
	iss: issuer,
	aud: resource,
	client_id: "known",
	azp: "known",
	sub: "user",
	sid: "session",
	iat: now,
	exp: now + 300,
	scope: "profile",
};

/** @see https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization */
describe("MCP resource authorization", () => {
	it("advertises the resource without exposing secrets or accepting query tokens", async () => {
		const fetch = vi.fn<typeof globalThis.fetch>();
		const mcp = createAllAuthMcpResource({ ...options, fetch });
		expect(mcp.metadataUrl).toBe(
			"https://tools.example.test/.well-known/oauth-protected-resource/mcp",
		);
		expect(await mcp.metadata().json()).toEqual({
			resource,
			authorization_servers: [issuer],
			bearer_methods_supported: ["header"],
			scopes_supported: ["profile", "email"],
		});
		const missing = await mcp.authorize(call(), ["profile"]);
		expect(missing.ok).toBe(false);
		if (!missing.ok)
			expect(missing.response.headers.get("www-authenticate")).toContain(
				mcp.metadataUrl,
			);
		expect(
			await mcp.authorize(new Request(resource + "?access_token=ignored"), [
				"profile",
			]),
		).toMatchObject({ ok: false, response: { status: 400 } });
		await expect(mcp.authorize(call("opaque"), [])).rejects.toThrow();
		await expect(
			mcp.authorize(call("opaque"), ["unsupported"]),
		).rejects.toThrow();
		expect(fetch).not.toHaveBeenCalled();
	});
	it("checks audience, client, scope, session, expiry and token kind on each call", async () => {
		const fetch = vi.fn<typeof globalThis.fetch>();
		const mcp = createAllAuthMcpResource({ ...options, fetch });
		for (const invalid of [
			{ active: false },
			{ iss: resource },
			{ aud: issuer },
			{ client_id: "different", azp: "different" },
			{ sid: null },
			{ sub: null },
			{ exp: now - 1 },
			{ token_type: "DPoP" },
			{ cnf: {} },
		]) {
			fetch.mockResolvedValueOnce(Response.json({ ...grant, ...invalid }));
			expect(await mcp.authorize(call("opaque"), ["profile"])).toMatchObject({
				ok: false,
				response: { status: 401 },
			});
		}
		fetch.mockResolvedValueOnce(Response.json(grant));
		const scoped = await mcp.authorize(call("opaque"), ["profile", "email"]);
		expect(scoped).toMatchObject({ ok: false, response: { status: 403 } });
		if (!scoped.ok)
			expect(scoped.response.headers.get("www-authenticate")).toContain(
				'scope="profile email"',
			);
		fetch.mockRejectedValueOnce(new Error("offline"));
		expect(await mcp.authorize(call("opaque"), ["profile"])).toMatchObject({
			ok: false,
			response: { status: 503 },
		});
		for (const [url, init] of fetch.mock.calls) {
			expect(url).toBe(issuer + "/api/auth/oauth2/introspect");
			expect(init).toMatchObject({
				credentials: "omit",
				redirect: "error",
				cache: "no-store",
			});
			expect(new Headers(init?.headers).has("cookie")).toBe(false);
		}
	});
});
