import { afterEach, describe, expect, it, vi } from "vitest";
import { sendWorkspaceInvitationEmail } from "../workspaces/email";
import { consoleOrganizationRoute } from "./organization-route";

const mock = vi.hoisted(() => ({
	env: {
		ALLAUTH_AUTH_URL: "https://login.operator.example",
		EMAIL_PROVIDER: "resend" as const,
		RESEND_API_KEY: "re_localfixture",
		EMAIL_FROM: "team@operator.example",
	},
	execute: vi.fn(),
}));
vi.mock("../auth", () => ({ getAuthEnvironment: async () => mock.env }));
vi.mock("../workspaces/authorization", () => ({
	requirePlatformDirectoryAdmin: async () => ({ user: { id: "owner" } }),
}));
vi.mock("../postgres-database", () => ({
	postgresDatabase: () => ({ db: {} }),
}));
vi.mock("../projects/registry", () => ({ projectRegistryPool: () => ({}) }));
vi.mock("../projects/runtime", () => ({
	withProjectOrganizationConsole: vi.fn(),
}));
vi.mock("./organizations", () => ({
	executeConsoleOrganization: mock.execute,
}));

const inviter = { name: "Owner", email: "owner@example.org" };
const workspace = {
	id: "space",
	name: "Team",
	slug: "team",
	protected: false,
	createdBy: "owner",
	createdAt: new Date(),
	updatedAt: new Date(),
};
const invitation = {
	id: "inv",
	email: "new@example.org",
	workspaceId: "space",
	role: "member" as const,
	status: "pending" as const,
	invitedBy: "owner",
	acceptedBy: null,
	expiresAt: new Date(),
	createdAt: new Date(),
	updatedAt: new Date(),
};
const send = () =>
	sendWorkspaceInvitationEmail(inviter, workspace, invitation, mock.env);
afterEach(() => vi.unstubAllGlobals());

/** @see ../../../../docs/SELF_HOSTING.md */
describe("shared transactional mail transport", () => {
	it("sends workspace invitations with the configured operator sender", async () => {
		const transport = vi.fn(async () => Response.json({ id: "accepted" }));
		vi.stubGlobal("fetch", transport);
		expect((await send()).status).toBe("accepted");
		expect(transport).toHaveBeenCalledWith(
			"https://api.resend.com/emails",
			expect.objectContaining({
				body: expect.stringContaining("team@operator.example"),
			}),
		);
	});
	it("uses shared Resend for platform organisation invitations, retaining committed invites if delivery fails", async () => {
		const transport = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(Response.json({ id: "accepted" }));
		vi.stubGlobal("fetch", transport);
		mock.execute.mockImplementation(
			async (_db, _req, read: () => Promise<unknown>) => {
				await read();
				return {
					invitationDelivery: { invitation, inviter, organization: workspace },
				};
			},
		);
		for (const accepted of [false, true]) {
			const request = new Request(
				mock.env.ALLAUTH_AUTH_URL +
					"/api/admin/organizations/space/invitations",
				{
					method: "POST",
					headers: {
						origin: mock.env.ALLAUTH_AUTH_URL,
						"content-type": "application/json",
					},
					body: JSON.stringify({ action: "send" }),
				},
			);
			const result = await consoleOrganizationRoute(
				request,
				"space",
				"invitations",
			);
			expect(result.status).toBe(accepted ? 201 : 502);
			expect(await result.json()).toMatchObject({
				emailAccepted: accepted,
				invitation: { id: invitation.id },
			});
		}
	});
});
