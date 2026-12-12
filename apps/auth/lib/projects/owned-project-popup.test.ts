import { Pool } from "pg";
import { describe, expect, it, vi } from "vitest";
import type { AuthPolicy } from "../auth-policy/policy";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { createOwnedProjectEngine } from "./owned-project-engine";

const origin = "https://popup.fixture.example";
const issuer = "https://broker.fixture.example";

async function configuration(
	policy: Partial<AuthPolicy>,
	oauthPopup?: boolean,
) {
	const database = new Pool();
	vi.spyOn(database, "connect").mockImplementation(() => {
		throw new Error("Public provider settings must not open a connection.");
	});
	const engine = createOwnedProjectEngine({
		database,
		project: {
			schemaName: `allauth_project_${"a".repeat(32)}`,
			slug: "popup-fixture",
		},
		baseURL: origin,
		basePath: "/api/auth",
		trustedOrigins: [],
		trustedIP: () => "203.0.113.1",
		signingSecret: "isolated-synthetic-project-popup-fixture",
		policy: { ...defaultAuthPolicy, ...policy },
		oauth: {
			oauthPopup,
			defaultErrorURL: `${origin}/auth-error`,
			broker: {
				hintGoogle: true,
				clientId: "popup-fixture",
				clientSecret: "synthetic-popup-fixture",
				issuer: `${issuer}/api/auth`,
				discoveryURL: `${issuer}/.well-known/openid-configuration`,
				redirectURI: `${origin}/api/auth/callback/allauth`,
			},
		},
	});
	const response = await engine.dispatch(
		new Request(`${origin}/api/auth/sdk/config`),
	);
	await database.end();
	expect(response.status).toBe(200);
	return response.json();
}

/** @see ../../../../docs/content/docs/integrations/allauth-managed-oauth.mdx */
describe("project popup availability", () => {
	it.each([
		{ mfaMode: "required", signUpEnabled: false },
		{ sessionTasks: { selectOrganization: true } },
		{ sessionTasks: { requireMfaEnrollment: true } },
		{ phoneAuthentication: { phoneSignUp: false, smsSecondFactor: true } },
	] satisfies Partial<AuthPolicy>[])("preserves the provider but hides the popup for %j", async (policy) => {
		const data = await configuration(policy, true);
		expect(data).toMatchObject({ googleProvider: "allauth" });
		expect(data).not.toHaveProperty("oauthPopup");
	});

	it("preserves opt-in behavior when additional tasks are disabled", async () => {
		expect(await configuration({})).not.toHaveProperty("oauthPopup");
		expect(await configuration({}, true)).toHaveProperty("oauthPopup", true);
		expect(
			await configuration(
				{
					sessionTasks: {
						requireMfaEnrollment: false,
						selectOrganization: false,
					},
					phoneAuthentication: { phoneSignUp: true, smsSecondFactor: false },
				},
				true,
			),
		).toHaveProperty("oauthPopup", true);
	});
});
