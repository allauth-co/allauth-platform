// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { RetentionTable, UserActivityCalendar } from "./analytics-history";

let client: QueryClient;
let root: Root;
let container: HTMLDivElement;
let requests: URL[];
const from = "2024-01-01",
	to = "2024-01-30";
const history = { from, to, firstCompleteDay: "2024-01-01", through: to };
beforeEach(() => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	requests = [];
	vi.stubGlobal(
		"fetch",
		vi.fn(async (path: string) => {
			const url = new URL(path, "https://console.example.test");
			requests.push(url);
			if (!url.pathname.startsWith("/api/projects/alpha/"))
				return Response.json({}, { status: 403 });
			if (url.searchParams.get("report") === "retention")
				return Response.json({
					...history,
					cohorts: [
						{
							from,
							to: "2024-01-07",
							size: 4,
							cells: [
								{ week: 1, status: "complete", retained: 3 },
								{ week: 2, status: "complete", retained: 0 },
								{ week: 4, status: "pending", retained: null },
							],
						},
					],
				});
			return Response.json({
				...history,
				days: [
					{ day: "2024-01-01", status: "unknown", sources: [] },
					{ day: "2024-01-02", status: "partial", sources: ["session"] },
					{
						day: "2024-01-03",
						status: "complete",
						sources: ["sign-in", "mutation"],
					},
					{ day: "2024-01-04", status: "complete", sources: [] },
					{ day: "2024-01-05", status: "in-progress", sources: ["sign-in"] },
				],
			});
		}),
	);
	client = new QueryClient();
	container = document.createElement("div");
	document.body.appendChild(container);
	root = createRoot(container);
});
afterEach(async () => {
	await act(async () => root.unmount());
	client.clear();
	container.remove();
	vi.unstubAllGlobals();
});
async function render(child: ReactElement, text: string) {
	await act(async () =>
		root.render(createElement(QueryClientProvider, { client }, child)),
	);
	await act(async () => {
		await vi.waitFor(() => expect(container.textContent).toContain(text));
	});
}
it("shows measured zero and pending windows separately, scoped to the active environment", async () => {
	const table = (project: string) =>
		createElement(RetentionTable, {
			project,
			entity: "organizations",
			from,
			to,
		});
	await render(table("alpha"), "Retention by creation week");
	await act(async () => {
		await vi.waitFor(() =>
			expect(container.querySelector("tbody")?.textContent).toContain(
				"Pending",
			),
		);
	});
	const cells = Array.from(
		container.querySelectorAll("td"),
		(cell) => cell.textContent,
	);
	expect(cells).toEqual(["4", "75% (3)", "0% (0)", "Pending"]);
	expect(requests[0]?.pathname).toBe(
		"/api/projects/alpha/auth/control/analytics/history",
	);
	expect(Object.fromEntries(requests[0]!.searchParams)).toEqual({
		report: "retention",
		entity: "organizations",
		from,
		to,
	});
	await render(table("beta"), "do not have permission");
	expect(container.querySelector("tbody")).toBeNull();
});
it("labels incomplete days, counts complete days and exposes daily sources by keyboard", async () => {
	await render(
		createElement(UserActivityCalendar, { project: "alpha", userId: "user+a" }),
		"Active on 1 of 2 complete days",
	);
	expect(requests[0]?.searchParams.get("userId")).toBe("user+a");
	expect(requests[0]?.searchParams.get("range")).toBe("30d");
	const day = (value: string) =>
		container.querySelector<HTMLButtonElement>(
			`button[aria-label^="2024-01-${value}"]`,
		)!;
	expect(day("01").title).toContain("History unavailable");
	expect(day("05").title).toContain("In progress");
	await act(async () => day("02").click());
	const details = () =>
		container.querySelector('[aria-live="polite"]')?.textContent;
	expect(details()).toContain("Partial day · Valid session check");
	await act(async () => {
		day("02").dispatchEvent(
			new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }),
		);
	});
	expect(document.activeElement).toBe(day("03"));
	expect(details()).toContain("Sign-in, Authenticated action");
	await render(
		createElement(UserActivityCalendar, { project: "beta", userId: "user+a" }),
		"do not have permission",
	);
	expect(details()).toBeUndefined();
});
