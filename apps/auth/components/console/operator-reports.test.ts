// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { WebhooksManagement } from "../control/webhooks";
import { WorkspaceReportAccess } from "./operator-reports";
import type { WorkspaceDetail } from "./workspace-client";

let root: Root;
let client: QueryClient;
let container: HTMLDivElement;
const fetchFixture = vi.fn<typeof fetch>();
const workspace = (manage: boolean): WorkspaceDetail => ({
	workspace: {
		id: "team",
		role: manage ? "admin" : "member",
		protected: false,
		name: "Team",
		slug: "team",
		createdBy: null,
		createdAt: "2024-01-01",
		updatedAt: "2024-01-01",
		applicationCount: 1,
		environmentCount: 1,
		memberCount: 2,
	},
	members: manage
		? [
				{
					id: "m",
					userId: "person",
					name: "Viewer",
					email: "viewer@example.test",
					role: "member",
					createdAt: "2024-01-01",
				},
			]
		: [],
	permissions: { manage, manageOwners: false },
	invitations: [],
	limits: {
		ownedWorkspaces: 2,
		applicationsPerWorkspace: 5,
		environmentsPerApplication: 2,
		membersPerWorkspace: 50,
		pendingInvitationsPerWorkspace: 20,
		invitationExpiryDays: 7,
	},
});
const scope = {
	id: "alpha",
	name: "Test app",
	environment: "development",
	analytics: false,
	audit: true,
};
beforeEach(() => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	vi.stubGlobal("fetch", fetchFixture.mockReset());
	client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
	container = document.createElement("div");
	document.body.appendChild(container);
	root = createRoot(container);
});
afterEach(async () => {
	await act(async () => root.unmount());
	container.remove();
	client.clear();
	vi.unstubAllGlobals();
});
async function show(node: ReactElement) {
	await act(async () =>
		root.render(createElement(QueryClientProvider, { client }, node)),
	);
}
async function visible(text: string) {
	await act(async () => {
		await vi.waitFor(() => expect(container.textContent).toContain(text));
	});
}
it("exposes only the delegated report without member management actions", async () => {
	fetchFixture
		.mockResolvedValueOnce(
			Response.json({ manage: false, environments: [scope], grants: [] }),
		)
		.mockResolvedValueOnce(
			Response.json({
				events: [
					{
						createdAt: "2024-01-01T12:00:00Z",
						type: "session.event",
						outcome: "success",
					},
				],
				retentionDays: 7,
				more: false,
			}),
		);
	await show(
		createElement(WorkspaceReportAccess, { detail: workspace(false) }),
	);
	await visible("View audit events");
	expect(container.textContent).not.toMatch(
		/Save report|View analytics|Viewer/,
	);
	expect(container.querySelector("form")).toBeNull();
	await act(async () => container.querySelector("button")!.click());
	await visible("session.event");
	expect(fetchFixture.mock.calls[1]?.[0]).toBe(
		"/api/workspaces/team/reports?environmentId=alpha&report=audit&offset=0",
	);
});
it("requires explicit checkboxes before saving scoped read-only grants", async () => {
	const model = {
		manage: true,
		environments: [{ ...scope, analytics: true }],
		grants: [],
	};
	fetchFixture
		.mockResolvedValueOnce(Response.json(model))
		.mockResolvedValueOnce(Response.json({ saved: true }))
		.mockResolvedValueOnce(Response.json(model));
	await show(createElement(WorkspaceReportAccess, { detail: workspace(true) }));
	await visible("Save report permissions");
	const checks = Array.from(
		container.querySelectorAll<HTMLInputElement>('input[type="checkbox"]'),
	);
	expect(checks.map((input) => input.checked)).toEqual([false, false]);
	await act(async () => checks[0]!.click());
	await act(async () => container.querySelector("form")!.requestSubmit());
	await visible("Report permissions saved.");
	const [path, options] = fetchFixture.mock.calls[1]!;
	expect(path).toBe("/api/workspaces/team/reports");
	expect(options?.method).toBe("PATCH");
	expect(JSON.parse(String(options?.body))).toEqual({
		environmentId: "alpha",
		memberId: "m",
		analytics: true,
		audit: false,
		revision: null,
	});
});
it("keeps redacted forwarding separate from normal identity subscriptions", async () => {
	client.setQueryData(["control", "alpha", "webhooks"], {
		endpoints: [],
		supportedEventTypes: ["user.created", "session.*", "audit.redacted"],
	});
	client.setQueryData(["control", "alpha", "deliveries", 0], {
		deliveries: [],
		total: 0,
	});
	fetchFixture.mockImplementation(async (url) =>
		Response.json(
			String(url).includes("deliveries")
				? { deliveries: [], total: 0 }
				: {
						endpoints: [],
						supportedEventTypes: [
							"user.created",
							"session.*",
							"audit.redacted",
						],
					},
		),
	);
	await show(createElement(WebhooksManagement, { project: "alpha" }));
	await visible("Forward redacted audit events only");
	const input = container.querySelector<HTMLInputElement>("#webhook-events")!;
	expect(input.value).toBe("user.created,session.*");
	await act(async () =>
		container
			.querySelector<HTMLInputElement>('input[type="checkbox"]')!
			.click(),
	);
	expect(input.value).toBe("audit.redacted");
	expect(input.readOnly).toBe(true);
});
