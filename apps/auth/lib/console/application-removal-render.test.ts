// @vitest-environment happy-dom
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	ApplicationRemovalPanel,
	canRemoveApplications,
} from "@/components/console/application-removal";

const state = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("@/components/console/common", async (load) => ({
	...(await load<object>()),
	managementRequest: state.request,
}));

const target = { workspaceId: "work", applicationId: "app" };
const preview = {
	...target,
	name: "Acme",
	revision: "fresh",
	blocked: null,
	environments: [
		{ environment: "development", slug: "acme-dev" },
		{ environment: "production", slug: "acme-prod" },
	],
};
const path = "/api/workspaces/work/applications/app";
const onRemoved = vi.fn();
const onClose = vi.fn();
let root: Root;
let container: HTMLDivElement;

beforeEach(() => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	vi.clearAllMocks();
	container = document.createElement("div");
	document.body.appendChild(container);
	root = createRoot(container);
});

afterEach(async () => {
	await act(async () => root.unmount());
	container.remove();
	vi.unstubAllGlobals();
});

async function render(blocked: string | null = null) {
	state.request.mockResolvedValueOnce({ ...preview, blocked });
	await act(async () =>
		root.render(
			createElement(ApplicationRemovalPanel, { target, onClose, onRemoved }),
		),
	);
}

function confirm() {
	return container.querySelector<HTMLButtonElement>('button[type="submit"]');
}

describe("unused application removal", () => {
	it("offers removal only for stored owners of ordinary workspaces", () => {
		expect(canRemoveApplications({ role: "owner", protected: false })).toBe(
			true,
		);
		expect(canRemoveApplications({ role: "owner", protected: true })).toBe(
			false,
		);
		for (const role of ["admin", "member", "platform-admin"] as const)
			expect(canRemoveApplications({ role, protected: false })).toBe(false);
		expect(
			canRemoveApplications({
				role: "platform-admin",
				protected: false,
				ownsWorkspace: true,
			}),
		).toBe(true);
	});

	it("checks both environments before accepting the exact displayed name", async () => {
		await render();
		expect(state.request).toHaveBeenCalledWith(path, {
			signal: expect.any(AbortSignal),
		});
		expect(container.textContent).toContain("acme-dev");
		expect(container.textContent).toContain("acme-prod");
		expect(confirm()?.disabled).toBe(true);
		const input = container.querySelector("input")!;
		const set = Object.getOwnPropertyDescriptor(
			HTMLInputElement.prototype,
			"value",
		)!.set!;
		for (const value of ["ACME", "Acme"]) {
			await act(async () => {
				set.call(input, value);
				input.dispatchEvent(new Event("input", { bubbles: true }));
			});
			expect(confirm()?.disabled).toBe(value !== "Acme");
		}
		state.request.mockResolvedValueOnce({ success: true });
		await act(async () => confirm()!.click());
		expect(state.request).toHaveBeenLastCalledWith(path, {
			method: "DELETE",
			body: JSON.stringify({ confirmation: "Acme", revision: "fresh" }),
		});
		expect(onRemoved).toHaveBeenCalledOnce();
	});

	it("keeps blocked applications intact and explains why", async () => {
		await render("Production has data.");
		expect(container.textContent).toContain("Production has data.");
		expect(container.querySelector("input")).toBeNull();
		expect(confirm()).toBeNull();
		expect(state.request).toHaveBeenCalledTimes(1);
		expect(onRemoved).not.toHaveBeenCalled();
	});
});
