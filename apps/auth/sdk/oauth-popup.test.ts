import { afterEach, describe, expect, it, vi } from "vitest";
import { publicSDKConfiguration } from "./branding";
import { createAllAuthProxy } from "./next";
import { signInWithPopup } from "./oauth-popup";

const origin = "https://app.example";
const callbackURL = origin + "/home";
afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});
describe("browser OAuth", () => {
	it("keeps only the public provider label and popup option in SDK config", () => {
		const result = publicSDKConfiguration({
			google: false,
			emailPassword: true,
			organizations: false,
			twoFactor: true,
			oidcLabel: "Example",
			oauthPopup: true,
			clientSecret: "private",
		});
		expect(result.capabilities).toMatchObject({
			oidcLabel: "Example",
			oauthPopup: true,
		});
		expect(JSON.stringify(result)).not.toContain("private");
	});
	it("terminates the popup locally with no cookies or forwarding", async () => {
		const proxy = createAllAuthProxy({
			project: "testing",
			appOrigin: origin,
			proxySecret: "a".repeat(64),
		});
		const fetcher = vi.fn();
		vi.stubGlobal("fetch", fetcher);
		const response = await proxy(
			new Request(origin + "/api/allauth/popup-return"),
			{ params: Promise.resolve({ all: ["popup-return"] }) },
		);
		expect(response.status).toBe(200);
		expect(response.headers.get("set-cookie")).toBeNull();
		expect(fetcher).not.toHaveBeenCalled();
	});
	it("falls back to the original redirect if a popup is blocked", async () => {
		vi.stubGlobal("window", { location: { origin }, open: () => null });
		const social = vi.fn().mockResolvedValue({ data: { redirect: true } });
		await signInWithPopup(
			{ signIn: { social }, getSession: vi.fn() },
			{ provider: "google", callbackURL },
		);
		expect(social).toHaveBeenCalledWith({ provider: "google", callbackURL });
	});
	it("ignores lookalike completions and rereads the same-origin session before navigation", async () => {
		vi.useFakeTimers();
		const assign = vi.fn();
		const popup = {
			opener: {},
			closed: false,
			close: vi.fn(),
			location: { href: "", replace: vi.fn() },
		};
		vi.stubGlobal("window", {
			location: { origin, assign },
			open: () => popup,
		});
		const social = vi
			.fn()
			.mockResolvedValue({ data: { url: "https://id.example/auth" } });
		const getSession = vi
			.fn()
			.mockResolvedValue({ data: { session: { id: "new" } } });
		const pending = signInWithPopup(
			{ signIn: { social }, getSession },
			{ provider: "google", callbackURL },
		);
		await vi.advanceTimersByTimeAsync(10);
		const target: string = social.mock.calls[0]![0].callbackURL;
		expect(popup.opener).toBeNull();
		expect(target.startsWith(origin + "/api/allauth/popup-return?")).toBe(true);
		popup.location.href = target.replace(origin, "https://other.example");
		await vi.advanceTimersByTimeAsync(500);
		expect(getSession).not.toHaveBeenCalled();
		popup.location.href = target;
		await vi.advanceTimersByTimeAsync(500);
		await pending;
		expect(getSession).toHaveBeenCalledOnce();
		expect(assign).toHaveBeenCalledWith(callbackURL);
		expect(popup.close).toHaveBeenCalled();
	});
});
