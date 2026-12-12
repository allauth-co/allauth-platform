import { beforeEach, describe, expect, it, vi } from "vitest";
import { oauthAdministration } from "./oauth-admin";

const fixture = vi.hoisted(() => {
	const env = {
		ALLAUTH_AUTH_URL: "https://login.operator.example.com",
		ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
		ALLAUTH_HOSTING_BASE_DOMAIN: "",
	};
	const project = {
		id: "project",
		workspaceId: "workspace",
		slug: "project-demo",
		schemaName: "allauth_project_" + "a".repeat(32),
		environment: "development",
		primaryOrigin: "https://demo.example.com",
		origins: ["https://preview.example.com"],
	};
	const document = {
		client_id: "https://customer.example.com/client.json",
		client_name: "Test application",
		redirect_uris: ["https://customer.example.com/return"],
		token_endpoint_auth_method: "none",
		scope: "openid",
	};
	return {
		env,
		project,
		document,
		check: vi.fn(async () => true),
		read: vi.fn(async () => document),
		audit: vi.fn(),
		query: vi.fn(async (sql: string) => ({
			rows: sql.startsWith("SELECT environment")
				? [project]
				: sql.includes("allauthCustomHostname")
					? [
							{ kind: "accounts", hostname: "accounts.customer.example.com" },
							{ kind: "frontend-api", hostname: "api.customer.example.com" },
						]
					: [],
		})),
	};
});
vi.mock("../auth-environment", () => ({
	getAuthEnvironment: async () => fixture.env,
}));
vi.mock("../projects/registry", () => ({
	getProject: async () => fixture.project,
}));
vi.mock("../projects/owned-project-admin-authority", () => ({
	lockOwnedProjectWorkspaceAdministrator: fixture.check,
}));
vi.mock("../workspaces/authorization", () => ({
	requireWorkspacePrincipal: async () => ({ user: { id: "admin" } }),
}));
vi.mock("../workspaces/repository", () => ({
	workspaceAudit: fixture.audit,
	workspaceTransaction: async (
		_env: unknown,
		callback: (db: { query: typeof fixture.query }) => Promise<unknown>,
	) => callback({ query: fixture.query }),
}));
vi.mock("./oauth-documents", async (original) => ({
	...(await original<typeof import("./oauth-documents")>()),
	readOAuthDocument: fixture.read,
}));

const origin = fixture.env.ALLAUTH_AUTH_URL;
const request = (body?: object, from = origin) =>
	new Request(
		origin + "/api/admin/projects/project-demo/oauth-integrations",
		body
			? {
					method: "PATCH",
					headers: { origin: from, "content-type": "application/json" },
					body: JSON.stringify(body),
				}
			: {},
	);
const inspect = { action: "inspect", url: fixture.document.client_id };

/** @see ../../../../docs/content/docs/integrations/allauth-managed-oauth.mdx */
describe("OAuth admin access and exact callbacks", () => {
	beforeEach(() => {
		vi.clearAllMocks();
	});
	it("checks origin and administrator access before reading documents", async () => {
		expect(
			(
				await oauthAdministration(
					request(inspect, "https://elsewhere.example.com"),
					fixture.project.slug,
				)
			).status,
		).toBe(403);
		expect(fixture.check).not.toHaveBeenCalled();
		fixture.check.mockResolvedValueOnce(false);
		expect(
			(await oauthAdministration(request(inspect), fixture.project.slug))
				.status,
		).toBe(403);
		expect(fixture.read).not.toHaveBeenCalled();
		expect(fixture.query).not.toHaveBeenCalled();
	});
	it("checks current administrator access again after fetching an approval", async () => {
		const response = await oauthAdministration(
			request(inspect),
			fixture.project.slug,
		);
		expect(response.status).toBe(200);
		const { review } = (await response.json()) as {
			review: { fingerprint: string };
		};
		vi.clearAllMocks();
		fixture.check.mockResolvedValueOnce(true).mockResolvedValueOnce(false);
		const body = {
			...inspect,
			action: "approve",
			version: 0,
			fingerprint: review.fingerprint,
		};
		expect(
			(await oauthAdministration(request(body), fixture.project.slug)).status,
		).toBe(403);
		expect(fixture.read).toHaveBeenCalledOnce();
		expect(fixture.check).toHaveBeenCalledTimes(2);
		expect(fixture.query).not.toHaveBeenCalled();
		expect(fixture.audit).not.toHaveBeenCalled();
	});
	it("does not accept a Development preview until it belongs to that project", async () => {
		const settings = {
			version: 0,
			enabled: false,
			popup: true,
			previews: ["https://unregistered.example.com"],
		};
		expect(
			(
				await oauthAdministration(
					request({ action: "settings", settings }),
					fixture.project.slug,
				)
			).status,
		).toBe(400);
		expect(fixture.audit).not.toHaveBeenCalled();
	});
	it("lists the deployment callback for platform scope", async () => {
		const response = await oauthAdministration(request());
		expect(await response.json()).toMatchObject({
			callbacks: [origin + "/api/auth/callback/allauth_oidc"],
			choices: [],
		});
	});
	it("lists only the primary proxy and active accounts callbacks on a self-host without default hosting", async () => {
		const response = await oauthAdministration(request(), fixture.project.slug);
		expect(await response.json()).toMatchObject({
			callbacks: [
				"https://demo.example.com/api/allauth/callback/allauth_oidc",
				"https://accounts.customer.example.com/api/auth/callback/allauth_oidc",
			],
			choices: fixture.project.origins,
		});
	});
});
