// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { ConsoleLogs } from "@/components/console/logs";

it("shows retained attempt histories and drops cached details on denial", async () => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const element = document.createElement("div");
	document.body.appendChild(element);
	const root = createRoot(element);
	const client = new QueryClient();
	const stamp = "2026-01-01T00:00:00Z";
	const steps = [
		{
			id: "ev",
			type: "auth.mfa-required",
			method: "Email and password",
			outcome: "success",
			createdAt: stamp,
		},
	];
	const row = {
		id: "ev",
		kind: "sign-in",
		status: "incomplete",
		link: "attempt",
		firstAt: stamp,
		lastAt: stamp,
		userId: "fixture-principal",
		steps,
		count: 1,
	};
	const calls: URL[] = [];
	let denied = false;
	vi.spyOn(globalThis, "fetch").mockImplementation(async (path) => {
		const url = new URL(String(path), "https://example.test");
		if (!url.pathname.endsWith("/logs/attempts"))
			return Response.json({ total: 0, events: [] });
		calls.push(url);
		if (denied) return new Response(null, { status: 403 });
		return Response.json({
			total: 3,
			retentionDays: 7,
			attempts: [
				row,
				{ ...row, id: "prior", status: "success", link: "session" },
				{ ...row, id: "unknown", link: "single", userId: null },
			],
		});
	});
	const click = async (label: string) => {
		const button = Array.from(element.querySelectorAll("button")).find(
			(item) =>
				(item.getAttribute("aria-label") ?? item.textContent?.trim()) === label,
		);
		expect(button?.disabled).toBe(false);
		await act(async () => button!.click());
		await act(async () => {
			await new Promise((resolve) => setTimeout(resolve, 20));
		});
	};
	try {
		await act(async () =>
			root.render(
				createElement(
					QueryClientProvider,
					{ client },
					createElement(ConsoleLogs, { project: "fixture-production" }),
				),
			),
		);
		await click("Attempts");
		expect(calls[0]?.pathname).toBe(
			"/api/projects/fixture-production/auth/control/logs/attempts",
		);
		expect(calls[0]?.searchParams.get("scope")).toBe("admin");
		expect(element.querySelectorAll("details")).toHaveLength(3);
		for (const expected of [
			"Second factor requested",
			"Incomplete",
			"Matched user and session",
			"Unlinked event",
			"Last 7 days",
			"Email and password",
			"fixture-principal",
		])
			expect(element.textContent).toContain(expected);
		const input =
			element.querySelector<HTMLInputElement>("input[name=userId]")!;
		input.value = " fixture-principal ";
		await click("Apply");
		expect(calls.at(-1)?.searchParams.get("userId")).toBe("fixture-principal");
		denied = true;
		await click("Refresh attempts");
		expect(element.querySelector('[role="alert"]')?.textContent).toContain(
			"permission",
		);
		expect(element.querySelector("details")).toBeNull();
	} finally {
		await act(async () => root.unmount());
		element.remove();
		client.clear();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	}
});
