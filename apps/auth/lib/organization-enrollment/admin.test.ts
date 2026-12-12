import { beforeEach, describe, expect, it, vi } from "vitest";
import { POST } from "@/app/api/admin/projects/[slug]/organization-policy/route";
import { administration, emailDomain } from "./policy";

const state = vi.hoisted(() => ({
	project: {
		id: "key",
		slug: "corp",
		schemaName: "allauth_project_" + "e".repeat(32),
		workspaceId: "tenant",
	},
	env: {
		ALLAUTH_AUTH_URL: "https://console.example.test",
		ALLAUTH_AUTH_SECRET: "disposable-auth-secret-for-policy-tests",
	},
	check: vi.fn(async () => true),
	audit: vi.fn(),
	query: vi.fn(),
	change: vi.fn(async () => ({ success: true })),
}));
vi.mock("../auth-environment", () => ({
	getAuthEnvironment: async () => state.env,
}));
vi.mock("../projects/registry", () => ({
	getProject: async () => state.project,
}));
vi.mock("../projects/owned-project-admin-authority", () => ({
	lockOwnedProjectWorkspaceAdministrator: state.check,
}));
vi.mock("../workspaces/authorization", () => ({
	requireWorkspacePrincipal: async () => ({ user: { id: "alice" } }),
}));
vi.mock("../workspaces/repository", () => ({
	workspaceAudit: state.audit,
	workspaceTransaction: async (
		_env: unknown,
		work: (db: object) => Promise<unknown>,
	) => work({ query: state.query }),
}));
vi.mock("./store", () => ({ administer: state.change }));

const origin = state.env.ALLAUTH_AUTH_URL;
const metadata = {
	action: "metadata",
	organizationId: "one",
	privateMetadata: { note: "confidential" },
	publicMetadata: { region: "au" },
};
function send(body: object, headers: Record<string, string> = {}) {
	return POST(
		new Request(origin + "/api/admin/projects/corp/organization-policy", {
			method: "POST",
			headers: { "content-type": "application/json", origin, ...headers },
			body: JSON.stringify(body),
		}),
		{ params: Promise.resolve({ slug: "corp" }) },
	);
}

describe("project organization administration", () => {
	beforeEach(() => vi.clearAllMocks());
	it("requires the exact console origin and current administrator authority for reads and writes", async () => {
		expect(
			(await send(metadata, { origin: "https://other.example" })).status,
		).toBe(403);
		expect(
			(await send(metadata, { authorization: "Bearer other" })).status,
		).toBe(403);
		expect(state.check).not.toHaveBeenCalled();
		state.check.mockResolvedValueOnce(false);
		expect((await send({ action: "read", organizationId: "one" })).status).toBe(
			403,
		);
		expect(state.query).not.toHaveBeenCalled();
		expect(state.change).not.toHaveBeenCalled();
		expect(state.audit).not.toHaveBeenCalled();
		const result = await send(metadata);
		expect(result.status).toBe(200);
		expect(result.headers.get("cache-control")).toBe("no-store");
		expect(state.query).toHaveBeenCalledWith(
			'SET LOCAL search_path TO "' + state.project.schemaName + '", pg_temp',
		);
		expect(state.audit).toHaveBeenCalledWith(
			expect.anything(),
			"alice",
			"organization.policy.metadata",
			"one",
			"tenant",
		);
		expect(JSON.stringify(state.audit.mock.calls)).not.toContain(
			"confidential",
		);
	});
	it("rejects oversized metadata, arbitrary namespaces, empty permissions and administrative roles", async () => {
		for (const roles of [
			{ admin: { "app.reports": ["read"] } },
			{ member: { "app.reports": ["read"] } },
			{ editor: { member: ["create"] } },
			{ editor: { apiKey: ["delete"] } },
			{ editor: { "app.reports": [] } },
			{ editor: { "app.reports": ["*"] } },
			{ editor: {} },
			{},
		])
			expect(
				administration.safeParse({ action: "define", name: "set", roles })
					.success,
			).toBe(false);
		expect(
			(
				await send({
					...metadata,
					privateMetadata: { large: "x".repeat(4096) },
				})
			).status,
		).toBe(400);
		expect((await send({ ...metadata, memberId: "unexpected" })).status).toBe(
			400,
		);
		expect(state.query).not.toHaveBeenCalled();
	});
	it("validates complete email addresses before comparing domains", () => {
		expect(emailDomain("a+b@CORP.example")).toBe("corp.example");
		for (const bad of [
			"@corp.example",
			"test@@corp.example",
			"user@corp.example.",
			"user@corp.example ",
			"a@corp.example\n",
		])
			expect(emailDomain(bad)).toBeUndefined();
	});
});
