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
	it("validates country codes and network masks before saving", () => {
		const restrictions = registrationPolicySchema.parse({
			...policy,
			blockedCountries: ["au ", "GB"],
			blockedNetworks: ["192.0.2.0/24", "2001:db8::/48"],
		});
		expect(restrictions.blockedCountries).toEqual(["AU", "GB"]);
		for (const list of [["USA"], ["zz"], ["AU", "au"], ["1A"]]) {
			expect(
				registrationPolicySchema.safeParse({
					...policy,
					blockedCountries: list,
				}).success,
			).toBe(false);
		}
		for (const item of [
			"10/8",
			"1.2.3.4/33",
			"0.0.0.0/-1",
			"::/129",
			"::ffff:192.0.2.1/128",
			"fe80::1%en0/64",
			"1.2.3.4/0/1",
		]) {
			expect(
				registrationPolicySchema.safeParse({
					...policy,
					blockedNetworks: [item],
				}).success,
			).toBe(false);
		}
	});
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
