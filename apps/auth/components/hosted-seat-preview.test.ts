// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://accounts.fixture.example"}
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { HostedSeatPreview } from "./hosted-seat-preview";

const basePath = "/api/auth/hosted-ui";
const userId = "owner";
const http = vi.fn<typeof fetch>();
const client = new QueryClient({
	defaultOptions: { queries: { retry: false, staleTime: Infinity } },
});
let dispose: (() => Promise<void>) | undefined;
afterEach(async () => {
	await dispose?.();
	client.clear();
	vi.unstubAllGlobals();
});

async function render(canManage: boolean, canPreviewSeats: boolean) {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	vi.stubGlobal("fetch", http.mockReset());
	const organizationId = "org";
	client.setQueryData(
		["seat-preview-access", userId, organizationId, basePath],
		{ enabled: true, canManage, canPreviewSeats },
	);
	const container = document.createElement("div");
	document.body.appendChild(container);
	const root = createRoot(container);
	dispose = async () => {
		await act(async () => root.unmount());
		container.remove();
	};
	await act(async () =>
		root.render(
			createElement(
				QueryClientProvider,
				{ client },
				createElement(HostedSeatPreview, { organizationId, userId, basePath }),
			),
		),
	);
	return container;
}

it.each([
	[true, false],
	[false, true],
])("hides previews when management or subscription authority is absent", async (owner, available) => {
	const panel = await render(owner, available);
	expect(panel.textContent).toBe("");
	expect(http).not.toHaveBeenCalled();
});

it("displays the provider's amount and effective time only for explicit sandbox previews", async () => {
	const panel = await render(true, true);
	expect(http).not.toHaveBeenCalled();
	const quote = {
		mode: "test",
		previousSeats: 3,
		targetSeats: 4,
		amountDueMinor: 613,
		currency: "usd",
		effectiveAt: "2026-12-01T09:35:53.000Z",
	};
	http.mockResolvedValueOnce(Response.json(quote));
	await act(async () => panel.querySelector("button")!.click());
	expect(http.mock.calls[0]?.[0]).toBe(basePath + "/sdk/tenant-billing");
	expect(JSON.parse(String(http.mock.calls[0]?.[1]?.body))).toEqual({
		organizationId: "org",
		action: "previewSeats",
	});
	expect(panel.textContent).toContain("USD 6.13");
	expect(panel.textContent).toContain("01 Dec 2026 09:35:53 GMT");
	expect(panel.textContent).toContain("3 to 4 seats");
	http.mockResolvedValueOnce(Response.json({ ...quote, mode: "live" }));
	await act(async () => panel.querySelector("button")!.click());
	expect(panel.textContent).not.toContain("USD 6.13");
	expect(panel.textContent).toContain("Estimate unavailable");
});
