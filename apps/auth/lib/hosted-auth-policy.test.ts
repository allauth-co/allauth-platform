import { beforeEach, describe, expect, it, vi } from "vitest";
import { defaultPasswordPolicy } from "./auth-policy/password";
import { defaultAuthPolicy } from "./auth-policy/policy";

const fixture = vi.hoisted(() => ({
	policy: {} as typeof defaultAuthPolicy,
	projectConfig: {
		apple: false,
		microsoft: false,
		googleProvider: null as string | null,
	},
	dispatch: vi.fn(),
	env: {} as Record<string, string>,
	binding: null as null | {
		hostname: string;
		project: { id: string; slug: string };
	},
}));
vi.mock("./domains/hosting", () => ({
	withPortalAuthDispatch: async (
		request: Request,
		callback: (
			dispatch: typeof fixture.dispatch,
			env: typeof fixture.env,
			request: Request,
			binding: typeof fixture.binding,
		) => Promise<Response>,
	) => callback(fixture.dispatch, fixture.env, request, fixture.binding),
}));
vi.mock("./projects/registry", () => ({ projectRegistryPool: () => ({}) }));
vi.mock("./managed/storage", () => ({ publicServiceFlags: async () => ({}) }));
vi.mock("./managed/oauth-storage", () => ({
	readOAuth: async () => ({
		policy: {
			popup: true,
			provider: {
				enabled: true,
				label: "Acme",
				encryptedSecret: "encrypted-private",
				clientId: "client-private",
			},
		},
	}),
}));
vi.mock("./auth-policy/storage", () => ({
	readAuthPolicy: async () => ({ policy: fixture.policy }),
}));
vi.mock("./branding/portal", () => ({
	readPublicApplicationBranding: async () => ({ name: "Fixture" }),
}));

import { GET } from "../app/api/config/route";

/** @see ../AUTHENTICATION_POLICY.md */
describe("hosted sign-in advertises the effective authentication policy", () => {
	beforeEach(() => {
		fixture.env = {};
		fixture.binding = null;
		fixture.policy = {
			...defaultAuthPolicy,
			emailAndPasswordEnabled: false,
			signUpEnabled: false,
			requireEmailVerification: false,
		};
		fixture.projectConfig = {
			apple: false,
			microsoft: false,
			googleProvider: null,
		};
		fixture.dispatch.mockImplementation(async () =>
			Response.json({
				...fixture.projectConfig,
				clientSecret: "fixture-private-secret",
				clientId: "fixture-client",
				emailPassword: true,
				signUpEnabled: true,
				emailVerificationRequired: true,
				passwordPolicy: defaultPasswordPolicy,
			}),
		);
	});
	it("publishes only the provider name and popup availability", async () => {
		const data = await (
			await GET(new Request("https://allauth.co/api/config"))
		).json();
		expect(data).toMatchObject({ oidcLabel: "Acme", oauthPopup: true });
		expect(JSON.stringify(data)).not.toContain("private");
	});
	/** @see ../../../docs/content/docs/integrations/allauth-managed-oauth.mdx */
	it("retains the platform provider but hides popup sign-in with required MFA", async () => {
		fixture.policy.mfaMode = "required";
		fixture.policy.requireEmailVerification = true;
		const data = await (
			await GET(new Request("https://allauth.co/api/config"))
		).json();
		expect(data).toMatchObject({ oidcLabel: "Acme" });
		expect(data).not.toHaveProperty("oauthPopup");
	});
	it("exposes the applied platform policy instead of unconditional signup and password UI", async () => {
		expect(
			await (await GET(new Request("https://allauth.co/api/config"))).json(),
		).toMatchObject({
			emailPassword: false,
			signUpEnabled: false,
			emailVerificationRequired: false,
		});
	});
	/** @see ../AUTHENTICATION_POLICY.md#password-rules */
	it("exposes this realm's saved password rules rather than the native verification cap", async () => {
		const passwordPolicy = {
			...defaultPasswordPolicy,
			minLength: 6,
			maxLength: 24,
			requireNumber: true,
		};
		fixture.policy.passwordPolicy = passwordPolicy;
		const response = await GET(
			new Request("https://allauth.co/api/config?project=foreign"),
		);
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(await response.json()).toMatchObject({ passwordPolicy });
	});
	it("reads the current hosted environment options without trusting a project query", async () => {
		Object.assign(fixture.projectConfig, {
			sms: true,
			phoneSignUp: true,
			smsSecondFactor: true,
		});
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		expect(
			await (
				await GET(
					new Request(
						"https://accounts.fixture.example/api/config?project=foreign",
					),
				)
			).json(),
		).toMatchObject({
			emailPassword: true,
			signUpEnabled: true,
			emailVerificationRequired: true,
			smsSecondFactor: true,
			phoneSignUp: true,
			broker: true,
		});
		const config = await (
			await GET(new Request("https://accounts.fixture.example/api/config"))
		).json();
		expect(config).not.toHaveProperty("sms");
	});
	it("advertises direct tenant Google without exposing credentials or losing app branding", async () => {
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		fixture.projectConfig.googleProvider = "google";
		const config = await (
			await GET(new Request("https://accounts.fixture.example/api/config"))
		).json();
		expect(config).toMatchObject({
			google: true,
			googleProvider: "google",
			broker: false,
			realmName: "Fixture",
			branding: { name: "Fixture" },
		});
		expect(JSON.stringify(config)).not.toContain("fixture-private-secret");
		expect(JSON.stringify(config)).not.toContain("fixture-client");
	});
	it("advertises only the configured tenant Apple provider without its signing credentials", async () => {
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		fixture.projectConfig.apple = true;
		const config = await (
			await GET(new Request("https://accounts.fixture.example/api/config"))
		).json();
		expect(config).toMatchObject({
			apple: true,
			appleProvider: "apple",
			branding: { name: "Fixture" },
		});
		expect(JSON.stringify(config)).not.toContain("fixture-private-apple-jwt");
	});
	it("advertises only the hosted environment's Microsoft provider and keeps its credentials private", async () => {
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		fixture.env = {
			MICROSOFT_CLIENT_ID: "platform-client",
			MICROSOFT_CLIENT_SECRET: "platform-secret",
		};
		expect(
			await (
				await GET(new Request("https://accounts.fixture.example/api/config"))
			).json(),
		).toMatchObject({ microsoft: false, microsoftProvider: null });
		fixture.projectConfig.microsoft = true;
		const config = await (
			await GET(new Request("https://accounts.fixture.example/api/config"))
		).json();
		expect(config).toMatchObject({
			microsoft: true,
			microsoftProvider: "microsoft",
			broker: true,
			branding: { name: "Fixture" },
		});
		expect(JSON.stringify(config)).not.toMatch(
			/fixture-client|fixture-private-microsoft-secret|platform-client|platform-secret/,
		);
	});
	it("keeps the shared Google broker when this tenant has no direct Google client", async () => {
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		fixture.env = {
			GOOGLE_CLIENT_ID: "shared-client",
			GOOGLE_CLIENT_SECRET: "shared-secret",
		};
		expect(
			await (
				await GET(new Request("https://accounts.fixture.example/api/config"))
			).json(),
		).toMatchObject({ google: true, googleProvider: "allauth", broker: true });
	});
	it("recognizes a hosted environment's own mail transport", async () => {
		fixture.binding = {
			hostname: "accounts.fixture.example",
			project: { id: "fixture-id", slug: "fixture-production" },
		};
		fixture.env = {
			ALLAUTH_PROJECT_FIXTURE_PRODUCTION_EMAIL_PROVIDER: "resend",
			ALLAUTH_PROJECT_FIXTURE_PRODUCTION_EMAIL_FROM: "security@fixture.example",
			ALLAUTH_PROJECT_FIXTURE_PRODUCTION_RESEND_API_KEY: "re_fixture_key",
		};
		expect(
			await (
				await GET(new Request("https://accounts.fixture.example/api/config"))
			).json(),
		).toMatchObject({ email: true });
		fixture.env.ALLAUTH_PROJECT_FIXTURE_PRODUCTION_RESEND_API_KEY = "";
		expect(
			await (
				await GET(new Request("https://accounts.fixture.example/api/config"))
			).json(),
		).toMatchObject({ email: false });
	});
});
