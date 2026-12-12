import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ConsoleAnalytics } from "@/components/console/analytics";
import ApplicationsPage from "../../app/admin/applications/page";

vi.mock("@/lib/console/page-scope", () => ({
	requireConsolePageScope: (slug: string) => ({
		env: { ALLAUTH_AUTH_URL: "https://auth.example" },
		selected: {
			name: "Fixture app",
			slug,
			primaryOrigin: "https://app.example",
			authPath: "/api/projects/example-app/auth",
		},
	}),
}));
vi.mock("@/lib/projects/registry", () => ({
	publicProject: (project: object) => project,
}));
vi.mock("@/components/management/applications", () => ({
	ApplicationsManagement: () => null,
}));

/** @see ../console/application-contract.ts */
describe("overview destinations", () => {
	it.each([
		undefined,
		"example-app",
	])("preserves MFA filter and OAuth count for %s", (project) => {
		const client = new QueryClient();
		client.setQueryData(["control", project ?? null, "overview"], {
			totals: {
				users: 12,
				organizations: 5,
				activeSessions: 8,
				applications: 9,
				managedApplications: 3,
				mfaUsers: 2,
			},
		});
		const html = renderToStaticMarkup(
			createElement(
				QueryClientProvider,
				{ client },
				createElement(ConsoleAnalytics, {
					project,
					workspace: project ? "workspace-a" : undefined,
				}),
			),
		);
		client.clear();
		const anchors = [
			...html.matchAll(/<a [^>]*href="([^"]+)"[^>]*>([\s\S]+?)<\/a>/g),
		];
		const href = (label: string) =>
			new URL(
				anchors
					.find(([, , text]) => text?.includes(label))![1]!
					.replaceAll("&amp;", "&"),
				"https://auth.example",
			);
		expect(href("MFA enrolled").searchParams.get("mfa")).toBe("enrolled");
		expect(href("MFA enrolled").searchParams.get("project")).toBe(
			project ?? null,
		);
		expect(href("OAuth applications").searchParams.get("workspace")).toBe(
			project ? "workspace-a" : null,
		);
		expect(
			anchors.find(([, , text]) => text?.includes("OAuth applications"))?.[2],
		).toContain(project ? "<strong>9</strong>" : "<strong>3</strong>");
	});

	it("lists only the selected project's OAuth clients with no write actions", async () => {
		const client = new QueryClient();
		client.setQueryData(["admin", "applications", "example-app"], {
			applications: [
				{
					client_name: "Fixture client",
					client_id: "client-one",
					redirect_uris: ["https://callback.example"],
					disabled: true,
				},
			],
		});
		client.setQueryData(["admin", "applications"], {
			applications: [{ client_name: "Platform only" }],
		});
		const page = await ApplicationsPage({
			searchParams: Promise.resolve({ project: "example-app" }),
		});
		const html = renderToStaticMarkup(
			createElement(QueryClientProvider, { client }, page),
		);
		client.clear();
		expect(html).toContain("Fixture client");
		expect(html).toContain("client-one");
		expect(html).toContain("https://callback.example");
		expect(html).toContain("Disabled");
		expect(html).not.toMatch(
			/Platform only|>Edit<|>Delete<|Register application/,
		);
	});
});
