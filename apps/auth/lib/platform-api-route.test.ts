import { describe, expect, it, vi } from "vitest";
import { platformApiRoute } from "./api";

const env = { ALLAUTH_AUTH_URL: "https://platform.example" };
vi.mock("./auth-environment", () => ({ getAuthEnvironment: async () => env }));
vi.mock("./auth", () => ({
	withAuth: vi.fn(() => {
		throw new Error("Unexpected compatibility handler");
	}),
}));

describe("platform management requests", () => {
	it("opens a workspace endpoint directly against the environment", async () => {
		const handler = vi.fn(async () => Response.json({ ok: true }));
		const response = await platformApiRoute(
			new Request("https://platform.example/api/workspaces"),
			handler,
		);
		expect(response.status).toBe(200);
		expect(handler).toHaveBeenCalledWith(env);
	});

	it("rejects a tenant selector before opening platform resources", async () => {
		const handler = vi.fn();
		const response = await platformApiRoute(
			new Request("https://platform.example/api/workspaces?project=tenant"),
			handler,
		);
		expect(response.status).toBe(400);
		expect(handler).not.toHaveBeenCalled();
	});
});
