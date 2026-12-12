// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://app.example"}
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";
import { createAllAuthClient } from "./client";
import { DeviceAccounts } from "./device-accounts";

/** @see docs/content/docs/integrations/allauth-device-accounts.mdx */
describe("browser accounts", () => {
	it("only loads accounts on demand, confirms removal and refreshes after a switch", async () => {
		vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
		const element = document.createElement("div");
		const root = createRoot(element);
		const rows = [true, false, false].map((current, i) => ({
			current,
			email: i + "@example.test",
			name: "Account",
			handle: String(i).repeat(64),
		}));
		const requests = vi.fn(async (url: string, options?: RequestInit) => {
			const path = new URL(String(url)).pathname;
			if (path === "/api/allauth/sdk/device-accounts")
				return Response.json(rows);
			const { handle } = JSON.parse(String(options?.body)) as {
				handle: string;
			};
			if (path.endsWith("/remove")) {
				expect(handle).toBe(rows[2].handle);
				rows.pop();
			} else {
				expect(path).toBe("/api/allauth/sdk/device-accounts/switch");
				expect(handle).toBe(rows[1].handle);
			}
			return Response.json({ success: true });
		});
		vi.stubGlobal("fetch", requests);
		const client = createAllAuthClient("/api/allauth", vi.fn());
		const switched = vi.fn();
		const click = async (text: string) => {
			const button = Array.from(element.querySelectorAll("button")).find(
				(node) =>
					(node.getAttribute("aria-label") || node.textContent) === text,
			);
			expect(button).toBeDefined();
			await act(async () => button?.click());
		};
		try {
			await act(async () =>
				root.render(<DeviceAccounts client={client} onSwitched={switched} />),
			);
			expect(requests).not.toHaveBeenCalled();
			await click("Switch account");
			expect(element.textContent).toContain("Current account");
			expect(element.innerHTML).not.toContain(rows[2].handle);
			await click("Sign out 2@example.test");
			expect(requests).toHaveBeenCalledTimes(1);
			await click("Confirm sign out");
			expect(element.textContent).not.toContain("2@example.test");
			await click("Switch to 1@example.test");
			expect(switched).toHaveBeenCalledOnce();
			expect(element.textContent).not.toContain("1@example.test");
		} finally {
			await act(async () => root.unmount());
			vi.unstubAllGlobals();
		}
	});
});
