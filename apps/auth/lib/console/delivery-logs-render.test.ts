// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { ConsoleLogs } from "@/components/console/logs";

it("switches among environment-specific audit, email and SMS logs", async () => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const fetcher = vi
		.spyOn(globalThis, "fetch")
		.mockImplementation(async (path) => {
			const url = new URL(String(path), "https://example.test");
			const channel = url.searchParams.get("channel");
			return Response.json(
				channel
					? {
							total: 1,
							retentionDays: 30,
							deliveries: [
								{
									id: "delivery",
									channel,
									status: "accepted",
									createdAt: "2026-01-01T12:00:00Z",
									recipient: channel === "sms" ? "***1234" : "a***@e***",
									provider: channel === "sms" ? "twilio" : "resend",
								},
							],
						}
					: { total: 0, events: [] },
			);
		});
	const container = document.createElement("div");
	const root = createRoot(container);
	const client = new QueryClient();
	const select = async (tab: string) => {
		const button = Array.from(container.querySelectorAll("button")).find(
			(el) => el.textContent?.trim() === tab,
		);
		expect(button?.disabled).toBe(false);
		await act(async () => button!.click());
		await act(async () => {
			await new Promise((resolve) => setTimeout(resolve, 10));
		});
	};
	try {
		await act(async () =>
			root.render(
				createElement(
					QueryClientProvider,
					{ client },
					createElement(ConsoleLogs, { project: "example-production" }),
				),
			),
		);
		await select("Email");
		expect(container.textContent).toContain("a***@e***");
		expect(container.textContent).toContain("30 days");
		await select("SMS");
		expect(container.textContent).toContain("***1234");
		expect(container.textContent).not.toContain("a***@e***");
		expect(
			fetcher.mock.calls.some(([path]) =>
				String(path).startsWith(
					"/api/projects/example-production/auth/control/logs/delivery?channel=sms",
				),
			),
		).toBe(true);
		await select("Application");
		expect(container.textContent).not.toContain("***1234");
	} finally {
		await act(async () => root.unmount());
		client.clear();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	}
});
