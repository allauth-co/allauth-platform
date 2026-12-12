import { expect, it } from "vitest";
import { rememberLoginMethod } from "./last-login-method";

it.each([
	["/sign-in/phone-number", "phone-number"],
	["/passkey/verify-authentication", "passkey"],
	["/callback/tenant-provider", "social"],
	["/sso/callback/organization", "sso"],
	["/two-factor/verify-totp", "two-factor"],
])("records a public method label on %s without provider or identity attributes", (path, method) => {
	const headers = new Headers();
	rememberLoginMethod(headers, "__Secure-allauth_project_fixture.", path, true);
	expect(headers.getSetCookie()).toEqual([
		`__Secure-allauth_project_fixture.last_used_login_method=${method}; Path=/; SameSite=Lax; Max-Age=2592000; Secure`,
	]);
});
it("never treats a session refresh or administrative action as a sign-in", () => {
	const headers = new Headers();
	rememberLoginMethod(headers, "better-auth.", "/get-session", false);
	rememberLoginMethod(
		headers,
		"better-auth.",
		"/admin/impersonate-user",
		false,
	);
	expect(headers.getSetCookie()).toEqual([]);
});
