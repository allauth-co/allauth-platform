import { describe, expect, it, vi } from "vitest";
import { budgetInput, defaultBudget, limitsFor } from "./policy";
import {
	approveVerification,
	sendVerification,
	verifyTurnstile,
} from "./providers";

const env = {
	ALLAUTH_TWILIO_ACCOUNT_SID: "AC" + "a".repeat(32),
	ALLAUTH_TWILIO_AUTH_TOKEN: "fixture",
	ALLAUTH_TWILIO_VERIFY_SERVICE_SID: "VA" + "a".repeat(32),
	ALLAUTH_TURNSTILE_SITE_KEY: "site",
	ALLAUTH_TURNSTILE_SECRET_KEY: "fixture",
};
const sid = "VE" + "a".repeat(32);
describe("managed service caps", () => {
	it("defaults real sends to zero, requires explicit budgets and never grants unlimited hosted usage", () => {
		expect(limitsFor(defaultBudget, "free", "sms")).toEqual([0, 0]);
		expect(limitsFor(defaultBudget, "internal", "sms")).toEqual([0, 0]);
		expect(limitsFor(defaultBudget, "self-hosted", "sms")).toBeNull();
		const budget = { ...defaultBudget, sms: { free: 2, pro: 20, total: 100 } };
		expect(limitsFor(budget, "pro", "sms")).toEqual([100, 20]);
		expect(
			budgetInput.safeParse({
				...budget,
				sms: { free: -1, pro: 20, total: 100 },
			}).success,
		).toBe(false);
		expect(
			budgetInput.safeParse({ ...budget, sms: { free: 2, pro: 1, total: 100 } })
				.success,
		).toBe(false);
	});
});
describe("managed authentication providers", () => {
	it("requires successful server verification for the exact challenge, hostname and action", async () => {
		const valid = { success: true, hostname: "app.example", action: "sms" };
		for (const [changes, expected] of [
			[{}, true],
			[{ hostname: "other.example" }, false],
			[{ action: "register" }, false],
			[{ success: false }, false],
		] as const) {
			const transport = vi.fn(async () =>
				Response.json({ ...valid, ...changes }),
			);
			expect(
				await verifyTurnstile(env, "value", "app.example", "sms", transport),
			).toBe(expected);
		}
	});
	it("requires a scoped verification SID and explicit approval", async () => {
		const transport = vi.fn(async () =>
			Response.json({
				sid,
				service_sid: env.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
				status: "pending",
			}),
		);
		expect(await sendVerification(env, "+61400000000", transport)).toBe(sid);
		expect(await approveVerification(env, sid, "123456", transport)).toBe(
			false,
		);
		transport.mockImplementation(async () =>
			Response.json({
				sid,
				service_sid: env.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
				status: "approved",
			}),
		);
		expect(await approveVerification(env, sid, "123456", transport)).toBe(true);
		expect(
			await approveVerification(
				env,
				"VE" + "b".repeat(32),
				"123456",
				transport,
			),
		).toBe(false);
	});
	it("never attempts network when operators have not configured providers", async () => {
		const sender = vi.fn();
		await expect(
			sendVerification({}, "+61400000000", sender),
		).rejects.toThrow();
		expect(
			await verifyTurnstile({}, "value", "test.example", "sms", sender),
		).toBe(false);
		expect(sender).not.toHaveBeenCalled();
	});
});
