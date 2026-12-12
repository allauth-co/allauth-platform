import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
	adminInput,
	machineAuthorization,
	machineInput,
	machineLimits,
	organizationInput,
} from "./policy";

describe("machine and organization credential boundaries", () => {
	const scopes = ["reports:read"];
	const audience = randomUUID();
	const key = "aamk_" + "k".repeat(43);
	const token = "aamt_" + "t".repeat(43);
	const org = "aaok_" + "o".repeat(43);
	const request = (value?: string, extra: Record<string, string> = {}) =>
		new Request("https://auth.example.test/api/projects/test/machines", {
			method: "POST",
			headers: {
				"allauth-machine-key": key,
				...(value ? { authorization: "Bearer " + value } : {}),
				...extra,
			},
		});
	it("separates compact machine tokens from opaque and browser credentials", () => {
		const compact = ["h", "p", "s".repeat(86)].join(".");
		const jwt = machineInput.parse({ action: "verifyJwt", scopes });
		expect(machineAuthorization(request(compact), jwt).bearer).toBe(compact);
		for (const invalid of [token, org, key, "h.p.s"])
			expect(() => machineAuthorization(request(invalid), jwt)).toThrow();
		expect(() =>
			machineAuthorization(
				request(compact, { origin: "https://example.test" }),
				jwt,
			),
		).toThrow();
		expect(
			machineInput.safeParse({
				action: "issueJwt",
				audience,
				scopes,
				expiresInSeconds: 61,
			}).success,
		).toBe(false);
	});

	it("requires an explicit scope subset and bounded lifetimes", () => {
		for (const invalid of [
			[],
			["*"],
			["reports:*"],
			["Reports:read"],
			["reports:read", "reports:read"],
		])
			expect(
				machineInput.safeParse({ action: "verify", scopes: invalid }).success,
			).toBe(false);
		for (const expiresInSeconds of [0, 1.5, 3601])
			expect(
				machineInput.safeParse({
					action: "issue",
					audience,
					scopes,
					expiresInSeconds,
				}).success,
			).toBe(false);
		expect(adminInput.safeParse({ action: "disable" }).success).toBe(false);
		expect(
			adminInput.safeParse({ action: "create", name: "A", expiresInDays: 91 })
				.success,
		).toBe(false);
		expect(
			organizationInput.safeParse({
				action: "create",
				name: "A",
				organizationId: "org",
				audience,
				scopes,
				userId: "attacker",
			}).success,
		).toBe(false);
	});
	it("separates machine, organization and user credentials and refuses browser transport", () => {
		const input = machineInput.parse({ action: "verify", scopes });
		const check = machineInput.parse({
			action: "verifyOrganizationKey",
			scopes,
			organizationId: "org",
		});
		expect(machineAuthorization(request(token), input)).toEqual({
			key,
			bearer: token,
		});
		expect(machineAuthorization(request(org), check)).toEqual({
			key,
			bearer: org,
		});
		for (const invalid of [undefined, "session", org, key])
			expect(() => machineAuthorization(request(invalid), input)).toThrow();
		expect(() => machineAuthorization(request(token), check)).toThrow();
		for (const name of [
			"cookie",
			"origin",
			"allauth-backend-key",
			"x-api-key",
			"allauth-proxy-signature",
			"sec-fetch-site",
		])
			expect(() =>
				machineAuthorization(request(token, { [name]: "test" }), input),
			).toThrow();
		expect(() =>
			machineAuthorization(
				request(token),
				machineInput.parse({ action: "issue", audience, scopes }),
			),
		).toThrow();
	});
	it("uses operational caps on both hosted and self-hosted deployments", () => {
		for (const mode of ["hosted", "self-hosted"]) {
			expect(
				machineLimits({
					ALLAUTH_DEPLOYMENT_MODE: mode,
					ALLAUTH_MACHINES_PER_PROJECT: "0",
					ALLAUTH_KEYS_PER_ORGANIZATION: "2",
					ALLAUTH_TOKENS_PER_MACHINE: "5",
				}),
			).toEqual({ perProject: 0, perOrganization: 2, tokensPerMachine: 5 });
			expect(() =>
				machineLimits({
					ALLAUTH_DEPLOYMENT_MODE: mode,
					ALLAUTH_MACHINES_PER_PROJECT: "201",
				}),
			).toThrow();
		}
	});
});
