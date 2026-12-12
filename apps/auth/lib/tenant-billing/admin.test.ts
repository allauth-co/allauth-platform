// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://auth.example"}
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TenantBillingSettings } from "@/components/console/tenant-billing";
import type { PublicSettings } from "./settings";
import { initialSettings, providers } from "./settings";

let root: Root;
let container: HTMLDivElement;
const http = vi.fn<typeof fetch>();
const model: PublicSettings = {
	canManage: true,
	version: 7,
	environment: "development",
	settings: {
		...initialSettings,
		provider: "stripe",
		enabled: true,
		plans: [{ code: "pro", label: "Pro", product: "price_1" }],
	},
	usageKeyConfigured: false,
	configured: {
		apiKey: true,
		webhookUser: false,
		webhookSecret: true,
		dubToken: false,
	},
	webhookUrl: "https://auth.example/hook",
	usageUrl: "https://auth.example/usage",
	pending: 0,
	failed: 0,
	lastReconciled: null,
};

beforeEach(() => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	vi.stubGlobal("fetch", http.mockReset());
	container = document.createElement("div");
	document.body.appendChild(container);
	root = createRoot(container);
});
afterEach(async () => {
	await act(async () => root.unmount());
	container.remove();
	vi.unstubAllGlobals();
});

it("shows the six scoped provider choices and rotates a key without resending saved credentials", async () => {
	http.mockResolvedValueOnce(Response.json(model));
	await act(async () =>
		root.render(createElement(TenantBillingSettings, { project: "fixture" })),
	);
	expect(http.mock.calls[0]?.[0]).toBe(
		"/api/admin/projects/fixture/tenant-billing",
	);
	const selects = container.querySelectorAll("select");
	expect([...selects[0]!.options].map((option) => option.value)).toEqual([
		"",
		...providers,
	]);
	const rotation = selects[2]!;
	const reporting = Array.from(container.querySelectorAll("label"))
		.find((label) => label.textContent?.includes("Report Stripe receipts"))
		?.querySelector("input");
	expect(reporting?.checked).toBe(false);
	await act(async () => reporting!.click());
	await act(async () => {
		rotation.value = "rotate";
		rotation.dispatchEvent(new Event("change", { bubbles: true }));
	});
	http.mockResolvedValueOnce(
		Response.json({ ...model, version: 8, usageKey: "new-key" }),
	);
	await act(async () => container.querySelector("form")!.requestSubmit());
	const saved = http.mock.calls[1]!;
	expect(saved[1]?.method).toBe("PATCH");
	expect(JSON.parse(String(saved[1]?.body))).toMatchObject({
		usageKey: "rotate",
		version: 7,
		secrets: {},
		revenueReporting: true,
		settings: model.settings,
	});
	expect(container.textContent).toContain("Backend key");
	expect(
		[...container.querySelectorAll("input")].some(
			(input) => input.value === "new-key",
		),
	).toBe(true);
	const hide = [...container.querySelectorAll("button")].find(
		(button) => button.textContent === "Hide key",
	)!;
	await act(async () => hide.click());
	expect(
		[...container.querySelectorAll("input")].some(
			(input) => input.value === "new-key",
		),
	).toBe(false);
});

it("edits plan features and enables Stripe seats only for an organisation catalog", async () => {
	http.mockResolvedValueOnce(Response.json(model));
	await act(async () =>
		root.render(createElement(TenantBillingSettings, { project: "fixture" })),
	);
	const field = (label: string) =>
		[...container.querySelectorAll("label")]
			.find((entry) => entry.textContent?.includes(label))!
			.querySelector("input")!;
	const seat = field("One paid seat");
	expect(seat.checked).toBe(false);
	expect(seat.disabled).toBe(true);
	const scope = container.querySelectorAll("select")[1]!;
	await act(async () => {
		scope.value = "organization";
		scope.dispatchEvent(new Event("change", { bubbles: true }));
	});
	expect(seat.disabled).toBe(false);
	await act(async () => seat.click());
	expect(container.textContent).toContain("Optional Stripe sandbox seat terms");
	for (const [label, value] of [
		["First checkout trial", "14"],
		["Included seats", "3"],
		["Maximum seats", "8"],
		["Included feature", "reports, custom-theme"],
	] as const) {
		await act(async () => {
			const input = field(label);
			Object.getOwnPropertyDescriptor(
				HTMLInputElement.prototype,
				"value",
			)!.set!.call(input, value);
			input.dispatchEvent(new Event("input", { bubbles: true }));
		});
	}
	http.mockResolvedValueOnce(Response.json({ ...model, version: 8 }));
	await act(async () => container.querySelector("form")!.requestSubmit());
	const saved = JSON.parse(String(http.mock.calls[1]?.[1]?.body));
	expect(saved.settings.plans).toEqual([
		{
			...model.settings.plans[0],
			perSeat: true,
			includedSeats: 3,
			maxSeats: 8,
			trialDays: 14,
			entitlements: ["reports", "custom-theme"],
		},
	]);
});

it("hides sandbox seat terms in production while retaining existing licensed pricing", async () => {
	http.mockResolvedValueOnce(
		Response.json({
			...model,
			environment: "production",
			settings: {
				...model.settings,
				scope: "organization",
				plans: [{ ...model.settings.plans[0], perSeat: true }],
			},
		}),
	);
	await act(async () =>
		root.render(createElement(TenantBillingSettings, { project: "fixture" })),
	);
	expect(container.textContent).toContain("One paid seat");
	expect(container.textContent).not.toContain(
		"Optional Stripe sandbox seat terms",
	);
});

it("resets the form between projects and exposes no mutation button to a read-only administrator", async () => {
	http
		.mockResolvedValueOnce(Response.json(model))
		.mockResolvedValueOnce(
			Response.json({ ...model, settings: initialSettings, canManage: false }),
		);
	await act(async () =>
		root.render(createElement(TenantBillingSettings, { project: "fixture" })),
	);
	await act(async () =>
		root.render(createElement(TenantBillingSettings, { project: "other" })),
	);
	expect(http.mock.calls[1]?.[0]).toBe(
		"/api/admin/projects/other/tenant-billing",
	);
	expect(container.textContent).toContain("Ask a workspace owner");
	expect(container.textContent).not.toContain("Save integrations");
	expect(container.querySelector("fieldset")?.disabled).toBe(true);
});
