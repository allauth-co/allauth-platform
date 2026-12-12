import { describe, expect, it } from "vitest";
import { authPolicySchema, defaultAuthPolicy } from "./policy";
import type { RegistrationPolicy } from "./registration";
import {
	registrationAddressAllowed,
	registrationPolicySchema,
} from "./registration";

const policy: RegistrationPolicy = {
	mode: "open",
	allow: [],
	deny: [],
	blockDisposable: true,
	blockAliases: true,
};

describe("project registration rules", () => {
	it("preserves the legacy policy and requires email verification when controls are enabled", () => {
		expect(authPolicySchema.parse(defaultAuthPolicy)).toEqual(
			defaultAuthPolicy,
		);
		expect(
			authPolicySchema.safeParse({
				...defaultAuthPolicy,
				registration: policy,
				requireEmailVerification: false,
			}).success,
		).toBe(false);
	});
	it("matches exact normalized allow entries and prioritizes blocked addresses and subdomains", () => {
		const rules = registrationPolicySchema.parse({
			...policy,
			allow: ["Example.com", " allowed@another.org ", "x@sub.blocked.org"],
			deny: ["deny@example.com", "blocked.org"],
		});
		expect(registrationAddressAllowed(rules, "ALLOWED@ANOTHER.ORG")).toBe(true);
		expect(registrationAddressAllowed(rules, "member@EXAMPLE.COM")).toBe(true);
		for (const value of [
			"other@another.org",
			"x@sub.blocked.org",
			"deny@example.com",
			"x@sub.example.com",
			"x@example.com.example",
		])
			expect(registrationAddressAllowed(rules, value)).toBe(false);
	});
	it.each([
		"a+b@example.com",
		"a.b@gmail.com",
		"a@googlemail.com",
		"a@sub.mailinator.com",
		"a@YOPMAIL.com",
	])("rejects %s only when enabled", (email) => {
		expect(registrationAddressAllowed(policy, email)).toBe(false);
		expect(
			registrationAddressAllowed(
				{ ...policy, blockAliases: false, blockDisposable: false },
				email,
			),
		).toBe(true);
	});
	it("retains ordinary dotted names without treating placeholders as real addresses", () => {
		expect(registrationAddressAllowed(policy, "a.b@example.com")).toBe(true);
		expect(
			registrationAddressAllowed(policy, "guest@anonymous.placeholder.invalid"),
		).toBe(false);
	});
	it("rejects unknown modes, wildcards, duplicate rules and untrusted terms links", () => {
		for (const patch of [
			{ mode: "manual" },
			{ allow: ["*.example.org"] },
			{ deny: ["user@example.org", "USER@example.org"] },
			...[
				"javascript:alert(1)",
				"http://example.com/terms",
				"https://example.com/terms?key=value",
				"https://user@example.com/terms",
			].map((url) => ({ terms: { version: "v2", url } })),
		])
			expect(
				registrationPolicySchema.safeParse({ ...policy, ...patch }).success,
			).toBe(false);
	});
});
