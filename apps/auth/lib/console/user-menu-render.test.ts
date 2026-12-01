import type { ComponentProps, ReactNode } from "react";
import { createElement } from "react";
import { renderToReadableStream, renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AllAuthUserMenu } from "@/components/allauth-user-menu";
import { SiteFrame } from "@/components/console/site-frame";
import { HostedAccountHeader } from "@/components/hosted-account-header";

const state = vi.hoisted(() => ({
	session: {
		user: {
			id: "signed-in-user",
			name: "Account Owner",
			email: "owner@example.com",
			emailVerified: true,
			image: null,
		},
		session: { impersonatedBy: null as string | null },
	},
	configuration: { broker: false } as { broker: boolean } | undefined,
	search: "",
}));

vi.mock("@/components/hosted-organization-client", () => ({
	useAccountBasePath: () => "/api/auth",
	useHostedOrganizationClient: () => ({
		useSession: () => ({ data: state.session }),
	}),
	platformBrowserClient: { useSession: () => ({ data: state.session }) },
}));
vi.mock("@/lib/configuration-client", () => ({
	useConfiguration: () => ({ data: state.configuration }),
}));
vi.mock("next/navigation", () => ({
	useSearchParams: () => new URLSearchParams(state.search),
	usePathname: () => "/account/security",
}));
vi.mock("@/components/theme-toggle", () => ({
	ThemeToggle: () => createElement("button", { type: "button" }, "Theme"),
}));
vi.mock("@/components/hosted-organizations", () => ({
	HostedOrganizationSwitcher: () =>
		createElement("button", { type: "button" }, "Portal organization selector"),
}));
// Render the menu's real content; Radix normally portals it only after opening.
vi.mock("@/components/ui/dropdown-menu", () => {
	const container = ({ children, ...props }: ComponentProps<"div">) =>
		createElement("div", props, children);
	return {
		DropdownMenu: ({ children }: { children: ReactNode }) => children,
		DropdownMenuContent: container,
		DropdownMenuGroup: container,
		DropdownMenuLabel: container,
		DropdownMenuSeparator: () => createElement("hr"),
		DropdownMenuTrigger: (props: ComponentProps<"button">) =>
			createElement("button", props),
		DropdownMenuItem: ({ children }: { children: ReactNode }) => children,
	};
});

function render(consoleHref?: string) {
	return renderToStaticMarkup(createElement(AllAuthUserMenu, { consoleHref }));
}

async function renderAccountShell() {
	const stream = await renderToReadableStream(
		createElement(SiteFrame, {
			header: createElement(HostedAccountHeader),
			children: "Fixture account page",
		}),
	);
	return new Response(stream).text();
}

beforeEach(() => {
	state.session.user.emailVerified = true;
	state.session.session.impersonatedBy = null;
	state.configuration = { broker: false };
	state.search = "";
});

describe("shared AllAuth user menu", () => {
	it("keeps the account avatar trigger and presents the signed-in identity with clear account actions", () => {
		const html = render();
		expect(html).toContain('aria-label="Account"');
		expect(html).toContain("allauth-user-trigger");
		expect(html).toContain("Account Owner");
		expect(html).toContain("owner@example.com");
		expect(html).toContain("Manage account");
		expect(html).toContain("Account security");
		expect(html).toContain("Console");
		expect(html).toContain("Sign out");
		expect(html).not.toContain("Switch account");
		expect(html).not.toContain("Add account");
	});

	it("uses the same local account and sign-out destinations and retains the selected console scope", () => {
		const destination = "/admin/projects?workspace=workspace-a";
		const html = render(destination);
		for (const path of [
			`/account?consoleReturnTo=${encodeURIComponent(destination)}`,
			`/account/security?consoleReturnTo=${encodeURIComponent(destination)}`,
			destination,
			"/sign-out",
		])
			expect(html).toContain(`href="${path}"`);
	});

	it("gives platform accounts one consistent console landing", () => {
		expect(render()).toContain('href="/admin/workspaces"');
	});

	it("restores the console section and scope after opening account settings", () => {
		const destination =
			"/admin/users?workspace=workspace-a&project=app-development";
		state.search = new URLSearchParams({
			consoleReturnTo: destination,
		}).toString();
		expect(render()).toContain(
			`href="${destination.replaceAll("&", "&amp;")}"`,
		);
	});

	it("returns to the same workspace settings tab from the account menu", () => {
		const destination = "/admin/workspaces?workspace=workspace-a&tab=settings";
		state.search = new URLSearchParams({
			consoleReturnTo: destination,
		}).toString();
		expect(render()).toContain(
			`href="${destination.replaceAll("&", "&amp;")}"`,
		);
	});

	it("falls back to the workspace landing for malformed return context", () => {
		state.search =
			"consoleReturnTo=%2Fadmin%2Fusers%3Fworkspace%3Da%26workspace%3Db";
		expect(render()).toContain('href="/admin/workspaces"');
	});

	it("uses the same avatar and console return destination in the account header without a personal workspace selector", async () => {
		const destination =
			"/admin/users?workspace=workspace-a&project=app-development";
		state.search = new URLSearchParams({
			consoleReturnTo: destination,
		}).toString();
		const html = await renderAccountShell();
		expect(html).toContain(
			'href="/admin/users?workspace=workspace-a&amp;project=app-development"',
		);
		expect(html).toContain(
			`href="/organizations?consoleReturnTo=${encodeURIComponent(destination)}"`,
		);
		expect(html.match(/class="[^"]*allauth-user-trigger/g)).toHaveLength(1);
		expect(html).not.toContain("Portal organization selector");
	});

	it("keeps a labelled organization selector on hosted account portals and hides console return links", async () => {
		state.configuration = { broker: true };
		state.search = new URLSearchParams({
			consoleReturnTo: "/admin/users?workspace=workspace-a",
		}).toString();
		const html = await renderAccountShell();
		expect(html).toContain("Portal organization selector");
		expect(html).toContain("Organization</span>");
		expect(html).not.toContain("Console");
		expect(html).not.toContain("consoleReturnTo");
	});

	it.each([
		"hosted",
		"unverified",
		"impersonated",
		"loading",
	])("keeps console navigation out of %s account menus", (mode) => {
		if (mode === "hosted") state.configuration = { broker: true };
		if (mode === "unverified") state.session.user.emailVerified = false;
		if (mode === "impersonated")
			state.session.session.impersonatedBy = "support-admin";
		if (mode === "loading") state.configuration = undefined;
		state.search = new URLSearchParams({
			consoleReturnTo: "/admin/users?workspace=workspace-a",
		}).toString();
		const html = render();
		expect(html).not.toContain("Console");
		expect(html).toContain("Manage account");
		expect(html).toContain("Account security");
		expect(html).toContain("Sign out");
		expect(html).toContain('href="/account"');
	});
});
