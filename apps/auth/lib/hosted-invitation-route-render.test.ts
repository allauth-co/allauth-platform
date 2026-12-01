// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://accounts.invitation.fixture.example"}

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import InvitationPage from "@/app/(auth)/accept-invitation/[id]/page";
import { HostedOrganizationProvider } from "@/components/hosted-organization-client";

const fixture = vi.hoisted(() => ({
	id: "invitation-link-fixture",

	push: vi.fn(),
}));

vi.mock("next/navigation", () => ({
	useParams: () => ({ id: fixture.id }),
	useRouter: () => ({ push: fixture.push }),
}));
let dispose: (() => Promise<void>) | undefined;

afterEach(async () => {
	await dispose?.();
	vi.unstubAllGlobals();
});

it("uses the verified gateway on a project host and the platform transport on the central host", async () => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	let basePath = "/api/auth/hosted-ui";
	const requests = vi.fn(async (input: string) => {
		const url = new URL(input, window.location.origin);
		expect(url.origin).toBe(window.location.origin);
		expect(url.pathname).toBe(`${basePath}/get-session`);
		return Response.json(null);
	});
	vi.stubGlobal("fetch", requests);
	const query = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	const container = document.createElement("div");
	document.body.appendChild(container);
	const root = createRoot(container);
	dispose = async () => {
		await act(async () => root.unmount());
		query.clear();
		container.remove();
	};
	const render = async () =>
		act(async () =>
			root.render(
				createElement(QueryClientProvider, {
					client: query,
					children: createElement(Suspense, {
						fallback: "Loading invitation…",
						children: createElement(HostedOrganizationProvider, {
							enabled: true,
							basePath,
							children: createElement(InvitationPage),
						}),
					}),
				}),
			),
		);
	await render();
	await vi.waitFor(() =>
		expect(container.textContent).toContain("Sign in with the email address"),
	);
	const link = container.querySelector("a[href^='/sign-in']")!;
	const target = new URL(link.getAttribute("href")!, window.location.origin);
	expect(target.searchParams.get("callbackUrl")).toBe(
		`/accept-invitation/${fixture.id}`,
	);
	expect(requests).toHaveBeenCalledOnce();

	basePath = "/api/auth";
	await render();
	await vi.waitFor(() =>
		expect(
			requests.mock.calls.some(
				([url]) => new URL(url).pathname === "/api/auth/get-session",
			),
		).toBe(true),
	);
});
