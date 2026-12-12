import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { createAllAuthClient } from "@allauth/js";
import { createAllAuthProxy, createAllAuthServer } from "@allauth/server";

// Run in a fresh consumer project with only the two packed SDKs installed.
const appOrigin = "https://app.example.test";
const options = {
	appOrigin,
	project: "sample-development",
	proxySecret: "b".repeat(64),
};
const proxy = createAllAuthProxy(options);
const account = {
	user: {
		id: "usr",
		name: "Test",
		email: "user@example.test",
		emailVerified: true,
	},
	session: {
		id: "sid",
		userId: "usr",
		createdAt: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 3600000).toISOString(),
		token: "redacted",
	},
};
let upstreamCalls = 0;
const transport = async (input, init) => {
	const req = new Request(input, init);
	const url = new URL(req.url);
	assert.equal(url.origin, "https://allauth.co");
	assert.equal(
		url.pathname,
		"/api/projects/sample-development/auth/get-session",
	);
	assert.equal(req.headers.get("allauth-proxy-origin"), appOrigin);
	assert.doesNotMatch(req.headers.get("cookie") ?? "", /private-cookie/);
	const signed = [
		req.headers.get("allauth-proxy-timestamp"),
		"GET",
		url.pathname + url.search,
		appOrigin,
		"",
		createHash("sha256")
			.update(new Uint8Array(await req.arrayBuffer()))
			.digest("hex"),
	].join("\n");
	assert.equal(
		req.headers.get("allauth-proxy-signature"),
		createHmac("sha256", options.proxySecret).update(signed).digest("hex"),
	);
	upstreamCalls++;
	return Response.json(account);
};
globalThis.window = { location: { origin: appOrigin } };
globalThis.fetch = async (input, init) => {
	const req = new Request(input, init);
	if (new URL(req.url).origin !== appOrigin) return transport(req);
	req.headers.set(
		"cookie",
		"unrelated=private-cookie; __Secure-allauth_project_sample-development.session_token=fixture",
	);
	return proxy(req);
};
const client = createAllAuthClient();
const result = await client.getSession();
assert.equal(result.error, null);
assert.equal(result.data?.user.id, "usr");
assert.equal(result.data?.session.token, undefined);
const auth = createAllAuthServer({ ...options, fetch: transport });
const current = await auth.requireSession(
	new Request(appOrigin + "/private", {
		headers: {
			cookie:
				"__Secure-allauth_project_sample-development.session_token=fixture",
		},
	}),
);
assert.equal(current.session.id, "sid");
assert.equal(upstreamCalls, 2);
console.log(
	"Installed browser, signed Fetch proxy and server guard verified without React.",
);
