import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { StaggeredNavFiles } from "./staggered-nav-files";

const state = vi.hoisted(() => ({
	mobileView: "closed" as "closed" | "site",
}));

vi.mock("next/navigation", () => ({ usePathname: () => "/" }));
vi.mock("@/lib/mobile-navigation", () => ({
	useMobileNavigationView: () => state.mobileView,
	setMobileNavigationView: vi.fn(),
}));

describe("the AllAuth documentation navigation", () => {
	it.each([
		["closed", 1],
		["site", 2],
	] as const)("routes all rendered sign-in links to AllAuth when the menu is %s", (view, count) => {
		state.mobileView = view;
		const html = renderToStaticMarkup(createElement(StaggeredNavFiles));
		const links = html.match(/href="https:\/\/allauth\.co\/sign-in"/g) ?? [];
		expect(links).toHaveLength(count);
		expect(html).not.toContain("https://dash.better-auth.com/sign-in");
	});
});
