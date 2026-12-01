// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://allauth.example"}
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { PlatformHostedAuth } from "@/components/platform-hosted-auth";

const state = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({
	useSearchParams: () => new URLSearchParams(state.search),
}));
vi.mock("@/lib/configuration-client", () => ({
	useConfiguration: () => ({
		data: {
			email: true,
			emailPassword: true,
			google: false,
			enterpriseSSO: false,
		},
	}),
}));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

it.each([
	"direct",
	"account-form",
])("follows a verified %s OAuth handoff once after MFA", async (mode) => {
	const query = "client_id=fixture&sig=signed";
	state.search =
		mode === "direct"
			? query
			: new URLSearchParams({
					returnTo: `/oauth2/continue?${query}`,
				}).toString();
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const fetcher = vi.fn(async (url: string, init: RequestInit) => {
		expect(url).toBe("/api/auth/two-factor/verify-totp");
		expect(init.credentials).toBe("same-origin");
		expect(JSON.parse(String(init.body))).toEqual({
			code: "123456",
			trustDevice: false,
			oauth_query: query,
		});
		return Response.json({
			redirect: true,
			url: "https://app.example/callback?code=one-use",
		});
	});
	vi.stubGlobal("fetch", fetcher);
	const navigate = vi
		.spyOn(window.location, "assign")
		.mockImplementation(() => {});
	const container = document.createElement("div");
	const root = createRoot(container);
	try {
		await act(async () =>
			root.render(createElement(PlatformHostedAuth, { view: "twoFactor" })),
		);
		container.querySelector<HTMLInputElement>('[name="code"]')!.value =
			"123456";
		await act(async () => {
			container
				.querySelector("form")!
				.dispatchEvent(
					new Event("submit", { bubbles: true, cancelable: true }),
				);
		});
		expect(fetcher).toHaveBeenCalledOnce();
		expect(navigate).toHaveBeenCalledExactlyOnceWith(
			"https://app.example/callback?code=one-use",
		);
	} finally {
		await act(async () => root.unmount());
	}
});
