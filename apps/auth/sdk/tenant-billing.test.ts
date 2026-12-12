// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://app.example"}
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createTenantBillingClient } from "./tenant-billing";
import { TenantBillingPanel } from "./tenant-billing-panel";

let root: Root;
let container: HTMLDivElement;
const http = vi.fn<typeof fetch>();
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

it("uses the scoped same-origin POST route for all browser actions", async () => {
	expect(() => createTenantBillingClient("//not-local.example")).toThrow();
	const api = createTenantBillingClient("/api/auth/hosted-ui/");
	http.mockImplementation(async () => Response.json({ enabled: false }));
	const scope = { organizationId: "org" };
	await api.state(scope);
	await api.checkout("pro", scope);
	await api.portal(scope);
	await api.check("exports", scope);
	await api.refresh(scope);
	await api.trackSignup({ clickId: "click", consent: true });
	expect(
		http.mock.calls.map(([url, options]) => {
			expect(url).toBe("/api/auth/hosted-ui/sdk/tenant-billing");
			expect(options).toMatchObject({
				credentials: "same-origin",
				method: "POST",
				redirect: "error",
			});
			return JSON.parse(String(options?.body));
		}),
	).toEqual([
		{ action: "state", ...scope },
		{ action: "checkout", plan: "pro", ...scope },
		{ action: "portal", ...scope },
		{ action: "check", feature: "exports", ...scope },
		{ action: "refresh", ...scope },
		{ action: "lead", consent: true, clickId: "click" },
	]);
});

it("hides disabled billing, offers plan checkout to owners, and hides controls from members", async () => {
	http.mockResolvedValueOnce(Response.json({ enabled: false }));
	await act(async () => root.render(createElement(TenantBillingPanel)));
	expect(container.textContent).toBe("");
	const state = {
		enabled: true,
		plans: [{ code: "pro", label: "Pro" }],
		status: "none",
		active: false,
		canManage: true,
		canCheckout: true,
	};
	http.mockResolvedValueOnce(Response.json(state));
	await act(async () =>
		root.render(createElement(TenantBillingPanel, { organizationId: "a" })),
	);
	expect(container.textContent).toContain("Choose Pro");
	http.mockResolvedValueOnce(
		Response.json({
			...state,
			canManage: false,
			canCheckout: false,
			active: true,
			status: "active",
			plan: "pro",
		}),
	);
	await act(async () =>
		root.render(createElement(TenantBillingPanel, { organizationId: "b" })),
	);
	expect(container.textContent).toContain("Pro is active.");
	expect(container.querySelectorAll("button")).toHaveLength(0);
});

it("shows the seat shortfall and trial expiry for the current billing subject", async () => {
	const state = {
		enabled: true,
		plans: [{ code: "team", label: "Team" }],
		plan: "team",
		canCheckout: false,
		canManage: true,
		requiredSeats: 4,
	};
	http.mockResolvedValueOnce(
		Response.json({
			...state,
			active: false,
			status: "insufficient_seats",
			purchasedSeats: 2,
		}),
	);
	await act(async () =>
		root.render(createElement(TenantBillingPanel, { organizationId: "a" })),
	);
	expect(container.textContent).toContain("4 seats required, 2 purchased");
	http.mockResolvedValueOnce(
		Response.json({
			...state,
			active: true,
			status: "active",
			purchasedSeats: 4,
			trialEnd: "2099-01-01T00:00:00Z",
		}),
	);
	await act(async () =>
		root.render(createElement(TenantBillingPanel, { organizationId: "b" })),
	);
	expect(container.textContent).toContain("Trial ends");
	expect(container.textContent).not.toContain("restore access");
});
