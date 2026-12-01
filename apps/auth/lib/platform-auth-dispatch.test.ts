import { beforeEach, describe, expect, it, vi } from "vitest";
import { dispatchPlatformRequest } from "./platform-auth-dispatch";

const fixture = vi.hoisted(() => ({
	withIssuer: vi.fn(),
	legacyLoaded: vi.fn(),
	legacy: vi.fn(),
	device: vi.fn(),
	native: vi.fn(),
}));

vi.mock("./platform-issuer-runtime", () => ({
	withPlatformIssuerRuntime: fixture.withIssuer,
}));
vi.mock("./auth", () => {
	fixture.legacyLoaded();
	return { dispatchLegacyPlatformAuth: fixture.legacy };
});

const env = {
	ALLAUTH_AUTH_URL: "https://root.example",
	ALLAUTH_AUTH_SECRET: "disposable-platform-auth-dispatch-secret",
};
const writer = { writer: "allauth", revision: 3 } as const;
const rollback = { writer: "legacy", revision: 4 } as const;
const candidate = {
	dispatchDevice: fixture.device,
	dispatch: fixture.native,
};
let leaseOpen = false;

function admit(state: typeof writer | typeof rollback = writer) {
	fixture.withIssuer.mockImplementation(async (received, operation) => {
		expect(received).toBe(env);
		expect(leaseOpen).toBe(false);
		leaseOpen = true;
		try {
			return await operation({
				state,
				candidate: state.writer === "allauth" ? candidate : undefined,
			});
		} finally {
			leaseOpen = false;
		}
	});
}

beforeEach(() => {
	fixture.withIssuer.mockReset();
	fixture.device.mockReset();
	fixture.native.mockReset();
	fixture.legacy.mockReset();
	admit();
});

describe("platform HTTP authority", () => {
	it("uses the first-party device dispatch before the general issuer without loading the legacy handler", async () => {
		fixture.device.mockImplementation(async (request: Request) => {
			expect(leaseOpen).toBe(true);
			expect(request.url).toBe(
				"https://root.example/api/auth/device/token?fixture=1",
			);
			expect(request.method).toBe("POST");
			expect(request.headers.get("origin")).toBe("https://browser.example");
			expect(await request.text()).toBe("device fixture");
			return {
				kind: "response",
				response: Response.json({ pending: true }, { status: 400 }),
			};
		});
		const request = new Request(
			"https://ingress.example/api/auth/device/token?fixture=1",
			{
				method: "POST",
				headers: { origin: "https://browser.example" },
				body: "device fixture",
			},
		);
		const response = await dispatchPlatformRequest(request, env);
		expect(response.status).toBe(400);
		expect(fixture.native).not.toHaveBeenCalled();
		expect(fixture.legacy).not.toHaveBeenCalled();
		expect(fixture.legacyLoaded).not.toHaveBeenCalled();
	});

	it("does not retry a native denial or dispatch error through the fallback", async () => {
		fixture.native.mockResolvedValueOnce(
			Response.json({ code: "FORBIDDEN" }, { status: 403 }),
		);
		const request = new Request(
			"https://root.example/api/auth/passkey/verify-registration",
		);
		expect((await dispatchPlatformRequest(request, env)).status).toBe(403);
		fixture.native.mockRejectedValueOnce(
			new Error("Native storage unavailable"),
		);
		await expect(dispatchPlatformRequest(request, env)).rejects.toThrow(
			"Native storage unavailable",
		);
		expect(fixture.legacy).not.toHaveBeenCalled();
		expect(fixture.legacyLoaded).not.toHaveBeenCalled();
	});

	it.each([
		"/token",
		"/two-factor/send-otp",
		"/two-factor/verify-otp",
	])("keeps disabled path %s unavailable for both writer states", async (path) => {
		for (const state of [writer, rollback]) {
			admit(state);
			const response = await dispatchPlatformRequest(
				new Request(`https://ingress.example/api/auth${path}/?fixture=1`, {
					method: "POST",
				}),
				env,
			);
			expect(response.status).toBe(404);
			expect(await response.text()).toBe("Not Found");
		}
		expect(fixture.device).not.toHaveBeenCalled();
		expect(fixture.native).not.toHaveBeenCalled();
		expect(fixture.legacy).not.toHaveBeenCalled();
	});

	it("opens the fallback only for an unhandled request and passes the original ingress request under the same lease", async () => {
		const request = new Request(
			"https://ingress.example/api/auth/update-user?fixture=1",
			{
				method: "POST",
				headers: { origin: "https://root.example" },
				body: "legacy fixture",
			},
		);
		fixture.legacy.mockImplementation(async (original, environment, state) => {
			expect(leaseOpen).toBe(true);
			expect(original).toBe(request);
			expect(environment).toBe(env);
			expect(state).toBe(writer);
			expect(await original.text()).toBe("legacy fixture");
			return Response.json({ legacy: true });
		});
		const response = await dispatchPlatformRequest(request, env);
		expect(await response.json()).toEqual({ legacy: true });
		expect(fixture.legacyLoaded).toHaveBeenCalledOnce();
		expect(fixture.legacy).toHaveBeenCalledOnce();
		expect(leaseOpen).toBe(false);
	});

	it("passes the registered legacy writer and revision to the tagged rollback handler", async () => {
		admit(rollback);
		const request = new Request("https://root.example/api/auth/device/token", {
			method: "POST",
		});
		fixture.legacy.mockResolvedValue(new Response(null, { status: 204 }));
		expect((await dispatchPlatformRequest(request, env)).status).toBe(204);
		expect(fixture.device).not.toHaveBeenCalled();
		expect(fixture.native).not.toHaveBeenCalled();
		expect(fixture.legacy).toHaveBeenCalledWith(request, env, rollback);
	});
});
