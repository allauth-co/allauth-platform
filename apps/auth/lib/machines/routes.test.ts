import { createHash, createHmac } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { projectProxySecret } from "../projects/proxy";
import type { Project } from "../projects/registry";
import {
	machineAdministration,
	machineRequest,
	organizationKeyRequest,
} from "./routes";

const state = vi.hoisted(() => ({
	project: {
		id: "project-one",
		slug: "demo-project",
		workspaceId: "workspace",
		schemaName: "allauth_project_" + "a".repeat(32),
		proxyVersion: "1",
		origins: ["https://app.example.test"],
	},
	env: {
		ALLAUTH_AUTH_URL: "https://auth.example.test",
		ALLAUTH_AUTH_SECRET: "server-only-credential-in-a-local-test",
	},
	admin: vi.fn(async () => true),
	audit: vi.fn(),
	execute: vi.fn(async () => ({ kind: "machine" })),
	change: vi.fn(async () => ({ key: "one-time-value", machine: { id: "m1" } })),
	organization: vi.fn(async () => ({ keys: [] })),
	principal: vi.fn(async () => ({
		user: { id: "local", emailVerified: true },
		session: { id: "s", userId: "local", impersonatedBy: "" },
	})),
}));
vi.mock("../auth-environment", () => ({
	getAuthEnvironment: async () => state.env,
}));
vi.mock("../projects/registry", () => ({
	getProject: async () => state.project,
	projectRegistryPool: () => ({}),
}));
vi.mock("../projects/owned-project-admin-authority", () => ({
	lockOwnedProjectWorkspaceAdministrator: state.admin,
}));
vi.mock("../workspaces/authorization", () => ({
	requireWorkspacePrincipal: async () => ({ user: { id: "workspace-owner" } }),
}));
vi.mock("../workspaces/repository", () => ({
	workspaceTransaction: async (
		_env: unknown,
		callback: (db: object) => Promise<unknown>,
	) => callback({}),
	workspaceAudit: state.audit,
}));
vi.mock("../projects/session-introspection-admission", () => ({
	consumeProxySessionCheck: async () => ({ allowed: true }),
}));
vi.mock("../projects/runtime", () => ({
	withResolvedProjectAuthEngine: async (
		_project: unknown,
		callback: (scope: object) => Promise<unknown>,
	) => callback({ engine: { readPrincipal: state.principal } }),
}));
vi.mock("./store", () => ({
	machineStore: () => ({
		administer: state.change,
		operate: state.execute,
		organization: state.organization,
	}),
}));
const origin = state.env.ALLAUTH_AUTH_URL;
const slug = state.project.slug;
const endpoint = "/api/projects/" + slug + "/machines";
function request(
	path: string,
	body: object,
	extra: Record<string, string> = {},
) {
	return new Request(origin + path, {
		method: "POST",
		headers: { "Content-Type": "application/json", ...extra },
		body: JSON.stringify(body),
	});
}
describe("machine request boundaries", () => {
	beforeEach(() => vi.clearAllMocks());
	it("checks same-origin and current workspace authority and never audits credentials", async () => {
		const action = { action: "create", name: "worker" };
		const path = "/api/admin/projects/" + slug + "/machines";
		expect(
			(await machineAdministration(request(path, action), slug)).status,
		).toBe(403);
		expect(state.admin).not.toHaveBeenCalled();
		state.admin.mockResolvedValueOnce(false);
		expect(
			(await machineAdministration(request(path, action, { origin }), slug))
				.status,
		).toBe(403);
		expect(state.change).not.toHaveBeenCalled();
		const response = await machineAdministration(
			request(path, action, { origin }),
			slug,
		);
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(await response.json()).toMatchObject({ key: "one-time-value" });
		expect(state.audit).toHaveBeenCalledWith(
			{},
			"workspace-owner",
			"machine.create",
			"m1",
			"workspace",
		);
		expect(JSON.stringify(state.audit.mock.calls)).not.toContain(
			"one-time-value",
		);
	});
	it("never routes server exchanges to the user session resolver", async () => {
		const headers = {
			"allauth-machine-key": "aamk_" + "k".repeat(43),
			authorization: "Bearer aamt_" + "a".repeat(43),
		};
		const action = { action: "verify", scopes: ["reports:read"] };
		const reply = await machineRequest(
			request(endpoint, action, headers),
			slug,
		);
		expect(reply.status).toBe(200);
		expect(reply.headers.get("set-cookie")).toBeNull();
		expect(
			(
				await machineRequest(
					request(endpoint, action, { ...headers, cookie: "auth=session" }),
					slug,
				)
			).status,
		).toBe(403);
		expect(
			(
				await machineRequest(
					request(endpoint, action, {
						...headers,
						authorization: "Bearer user-session",
					}),
					slug,
				)
			).status,
		).toBe(401);
		expect(state.principal).not.toHaveBeenCalled();
		expect(state.execute).toHaveBeenCalledOnce();
	});
	it("requires the project-specific app signature and a non-impersonated local session for organization keys", async () => {
		const path = endpoint + "/organization-keys";
		const input = { action: "list", organizationId: "org" };
		const timestamp = String(Math.floor(Date.now() / 1000));
		const appOrigin = state.project.origins[0]!;
		const signature = createHmac(
			"sha256",
			projectProxySecret(state.project as Project, state.env),
		)
			.update(
				[
					timestamp,
					"POST",
					path,
					appOrigin,
					"",
					createHash("sha256").update(JSON.stringify(input)).digest("hex"),
				].join("\n"),
			)
			.digest("hex");
		const headers = {
			"allauth-proxy-signature": signature,
			"allauth-proxy-timestamp": timestamp,
			"allauth-proxy-origin": appOrigin,
			cookie: "allauth_project_demo-project.session_token=test",
		};
		expect(
			(await organizationKeyRequest(request(path, input), slug)).status,
		).toBe(403);
		expect(
			(
				await organizationKeyRequest(
					request(path, { ...input, organizationId: "other" }, headers),
					slug,
				)
			).status,
		).toBe(403);
		expect(state.principal).not.toHaveBeenCalled();
		state.principal.mockResolvedValueOnce({
			user: { id: "local", emailVerified: true },
			session: { id: "s", userId: "local", impersonatedBy: "operator" },
		});
		expect(
			(await organizationKeyRequest(request(path, input, headers), slug))
				.status,
		).toBe(403);
		expect(state.organization).not.toHaveBeenCalled();
		expect(
			(await organizationKeyRequest(request(path, input, headers), slug))
				.status,
		).toBe(200);
		expect(state.organization).toHaveBeenCalledOnce();
	});
});
