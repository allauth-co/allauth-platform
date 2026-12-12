import { afterEach, describe, expect, it, vi } from "vitest";
import { createAllAuthClient } from "./index";

function browser() {
	const window = Object.assign(new EventTarget(), {
		location: { origin: "https://app.example", assign: vi.fn() },
		localStorage: { setItem: vi.fn() },
	});
	vi.stubGlobal("window", window);
	vi.stubGlobal("document", new EventTarget());
	const transport = vi.fn<typeof fetch>();
	vi.stubGlobal("fetch", transport);
	return { transport, window };
}

afterEach(() => vi.unstubAllGlobals());

describe("the framework-independent browser client", () => {
	it("keeps simultaneous organisation reads and permission checks scoped to their tab", async () => {
		const { transport } = browser();
		transport.mockImplementation(async () => Response.json({ success: false }));
		const { organization } = createAllAuthClient();
		expect(() => organization.forTab(" ")).toThrow(/organization/i);
		const one = organization.forTab("one");
		const two = organization.forTab("two");
		expect(Object.isFrozen(one)).toBe(true);
		const [, permission] = await Promise.all([
			one.listMembers({ limit: 10 }),
			two.hasPermission({ project: ["write"] }),
			one.getMemberRole(),
			two.listInvitations(),
			one.profile(),
			two.listTeams(),
			one.listRoles(),
		]);
		expect(permission.data?.success).toBe(false);
		expect(
			transport.mock.calls.map(([input, init]) => {
				const url = new URL(String(input));
				const body = init?.body ? JSON.parse(String(init.body)) : null;
				return [
					url.pathname.split("/").pop(),
					body?.organizationId ?? url.searchParams.get("organizationId"),
				];
			}),
		).toEqual([
			["list-members", "one"],
			["has-permission", "two"],
			["get-active-member-role", "one"],
			["list-invitations", "two"],
			["enrollment", "one"],
			["list-teams", "two"],
			["list-roles", "one"],
		]);
	});

	it("requires a browser and a relative, same-origin proxy path", () => {
		expect(() => createAllAuthClient()).toThrow(/browser/);
		browser();
		for (const basePath of [
			"//bad.test",
			"/auth/../escape",
			"https://app.example/auth",
		]) {
			expect(() => createAllAuthClient({ basePath })).toThrow(/same-origin/);
		}
	});

	it("keeps the app's cookie scope and distinguishes an absent session from a service failure", async () => {
		const { transport } = browser();
		transport
			.mockResolvedValueOnce(Response.json(null))
			.mockResolvedValueOnce(
				Response.json(
					{ message: "Slow down" },
					{ status: 429, headers: { "retry-after": "8" } },
				),
			)
			.mockResolvedValueOnce(Response.json({}, { status: 503 }));
		const client = createAllAuthClient({ basePath: "/proxy/auth/" });
		expect("useSession" in client).toBe(false);
		expect(await client.getSession()).toEqual({ data: null, error: null });
		expect((await client.getSession()).error).toMatchObject({
			status: 429,
			retryAfter: "8",
		});
		expect((await client.getSession()).error?.status).toBe(503);
		for (const [url, options] of transport.mock.calls) {
			expect(url).toBe("https://app.example/proxy/auth/get-session");
			expect(options).toMatchObject({
				method: "GET",
				redirect: "error",
				credentials: "same-origin",
				cache: "no-store",
			});
			expect(new Headers(options?.headers).has("x-allauth-sdk-version")).toBe(
				false,
			);
		}
	});

	it("shares one initial read, drops the old identity on logout, and removes listeners", async () => {
		const { transport, window } = browser();
		const cleanup = vi.spyOn(window, "removeEventListener");
		transport
			.mockResolvedValueOnce(
				Response.json({ user: { id: "u" }, session: { id: "s" } }),
			)
			.mockResolvedValueOnce(Response.json({ success: true }))
			.mockResolvedValueOnce(Response.json(null));
		const client = createAllAuthClient();
		const changes: (string | null)[] = [];
		const first = client.subscribeSession((s) =>
			changes.push(s.data?.user.id ?? null),
		);
		const second = client.subscribeSession(() => {});
		await vi.waitFor(() => expect(changes.at(-1)).toBe("u"));
		expect(transport).toHaveBeenCalledTimes(1);
		first();
		expect(cleanup).not.toHaveBeenCalled();
		const current: (string | null)[] = [];
		const third = client.subscribeSession((s) =>
			current.push(s.data?.user.id ?? null),
		);
		expect(current).toEqual(["u"]);
		await client.signOut();
		await vi.waitFor(() => expect(transport).toHaveBeenCalledTimes(3));
		expect(current.at(-1)).toBeNull();
		expect(changes.at(-1)).toBe("u");
		second();
		third();
		expect(cleanup).toHaveBeenCalledWith("storage", expect.any(Function));
	});

	it("passes an SMS challenge and reports pending MFA without opening a session", async () => {
		const { transport } = browser();
		const onTwoFactorRedirect = vi.fn();
		const client = createAllAuthClient({ onTwoFactorRedirect });
		transport
			.mockResolvedValueOnce(Response.json({ id: "challenge" }))
			.mockResolvedValueOnce(
				Response.json({ twoFactorRedirect: true, twoFactorMethods: ["totp"] }),
			);
		await client.phone.sendCode(
			{ phone: "+15550102030", purpose: "sign-in" },
			{
				headers: { "x-allauth-challenge": "proof" },
			},
		);
		await client.signIn.phone({ id: "challenge", code: "123456" });
		const [send, verify] = transport.mock.calls;
		expect(send[0]).toBe(
			"https://app.example/api/allauth/phone-number/send-otp",
		);
		expect(new Headers(send[1]?.headers).get("x-allauth-challenge")).toBe(
			"proof",
		);
		expect(verify[0]).toBe(
			"https://app.example/api/allauth/sign-in/phone-number",
		);
		expect(new Headers(verify[1]?.headers).has("x-allauth-challenge")).toBe(
			false,
		);
		expect(onTwoFactorRedirect).toHaveBeenCalledWith(["totp"]);
		expect(transport).toHaveBeenCalledTimes(2);
	});
});
