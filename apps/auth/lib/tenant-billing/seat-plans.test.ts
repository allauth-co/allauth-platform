import { afterEach, describe, expect, it, vi } from "vitest";
import type { ActiveIntegration, Binding } from "./configuration";
import { activate, mergeCredentials } from "./configuration";
import { customerState } from "./jobs";
import type { Customer } from "./provider";
import { previewSeatIncrease, reconcile, startCheckout } from "./provider";
import {
	checkoutSeats,
	initialSettings,
	settingsPatch,
	tenantSettings,
} from "./settings";

const plan = {
	code: "team",
	label: "Team",
	product: "price_team",
	perSeat: true as const,
	includedSeats: 3,
	maxSeats: 5,
	entitlements: ["reports"],
};
const settings = tenantSettings.parse({
	...initialSettings,
	provider: "stripe",
	enabled: true,
	scope: "organization",
	plans: [plan],
});
const project: Binding = {
	id: "project",
	workspaceId: "space",
	slug: "example",
	environment: "development",
	schemaName: "unused",
	primaryOrigin: "https://app.example.com",
};
const input = {
	version: 1,
	settings,
	credentials: { apiKey: "sk_test_mock", webhookSecret: "mock-notice" },
	usageKeyHash: null,
};
const config: ActiveIntegration = activate(input, project);
const end = Math.floor(Date.now() / 1000) + 3600;
const item = {
	id: "si_team",
	quantity: 3,
	current_period_end: end,
	price: { id: plan.product, currency: "usd" },
};
const subscription = {
	id: "sub_team",
	status: "active",
	customer: "cus_team",
	livemode: false,
	latest_invoice: "in_team",
	items: { data: [item], has_more: false },
	collection_method: "charge_automatically",
};
const price = {
	...item.price,
	livemode: false,
	active: true,
	type: "recurring",
	recurring: { usage_type: "licensed" },
	billing_scheme: "tiered",
	tiers_mode: "graduated",
	transform_quantity: null,
	tiers: [
		{ up_to: 3, unit_amount: 0, flat_amount: 2400 },
		{ up_to: null, unit_amount: 600, flat_amount: null },
	],
};
const account: Customer = {
	reference: "team",
	customerId: "cus_team",
	subscriptionId: "sub_team",
	checkoutId: "cs_team",
	checkoutUntil: null,
	product: plan.product,
	periodEnd: new Date(end * 1000),
	purchasedSeats: 3,
	status: "active",
	checkedAt: new Date(),
};
const parent = { subscription_details: { subscription: "sub_team" } };
const line = {
	parent: { subscription_item_details: { subscription_item: "si_team" } },
	pricing: { price_details: { price: plan.product } },
	quantity: 3,
	amount: 2400,
	period: { end },
};
const invoice = {
	id: "in_team",
	object: "invoice",
	amount_remaining: 0,
	status: "paid",
	customer: "cus_team",
	livemode: false,
	parent,
	lines: { has_more: false, data: [line] },
};
const preview = {
	id: "upcoming_in_mock",
	object: "invoice",
	status: "draft",
	customer: "cus_team",
	livemode: false,
	parent,
	currency: "usd",
	amount_due: 600,
	lines: { has_more: false, data: [{ ...line, quantity: 4, amount: 600 }] },
};
function mocked(...responses: unknown[]) {
	const http = vi.fn<typeof fetch>();
	for (const response of responses)
		http.mockResolvedValueOnce(Response.json(response));
	vi.stubGlobal("fetch", http);
	return http;
}
afterEach(() => vi.unstubAllGlobals());

/** @see https://docs.stripe.com/subscriptions/pricing-models/tiered-pricing */
describe("sandbox organisation seat plans", () => {
	it("requires an opt-in licensed organisation mapping and rejects live mode", async () => {
		for (const changes of [
			{ scope: "both" },
			{ provider: "polar" },
			...[
				{ perSeat: undefined },
				{ includedSeats: 0 },
				{ includedSeats: 6 },
				{ maxSeats: 1_000_001 },
				{ maxSeats: 4.5 },
			].map((update) => ({ plans: [{ ...plan, ...update }] })),
		])
			expect(
				tenantSettings.safeParse({ ...settings, ...changes }).success,
			).toBe(false);
		const production = { ...project, environment: "production" as const };
		expect(() => activate(input, production)).toThrow();
		expect(() =>
			mergeCredentials(
				input,
				settingsPatch.parse({
					version: 1,
					settings,
					secrets: { apiKey: "sk_live_fake" },
					confirmProduction: true,
				}),
				production,
			),
		).toThrow();
		const http = mocked();
		await expect(
			previewSeatIncrease({ ...config, live: true }, account, plan, 4),
		).rejects.toThrow();
		await expect(
			startCheckout(
				{ ...config, live: true },
				account,
				plan.product,
				"owner@example.test",
				project.primaryOrigin,
				"key",
				2,
			),
		).rejects.toThrow();
		expect(http).not.toHaveBeenCalled();
	});
	it.each([
		[1, 3],
		[3, 3],
		[4, 4],
		[5, 5],
	] as const)("uses %i members to reserve %i Stripe seats", async (members, seats) => {
		const http = mocked(price, {
			id: "cs_example",
			url: "https://checkout.stripe.com/mock",
		});
		await startCheckout(
			config,
			account,
			plan.product,
			"owner@example.test",
			project.primaryOrigin,
			"key",
			members,
		);
		expect(String(http.mock.calls[0]?.[0])).toContain(
			"/prices/price_team?expand[0]=tiers",
		);
		expect(
			new URLSearchParams(String(http.mock.calls[1]?.[1]?.body)).get(
				"line_items[0][quantity]",
			),
		).toBe(String(seats));
	});
	it("keeps existing per-unit behavior and refuses unsupported tier shapes or excessive memberships", async () => {
		expect(checkoutSeats({ ...plan, includedSeats: undefined }, 1)).toBe(1);
		const http = mocked();
		await expect(
			startCheckout(
				config,
				account,
				plan.product,
				"owner@example.test",
				project.primaryOrigin,
				"key",
				6,
			),
		).rejects.toMatchObject({ statusCode: 409 });
		expect(http).not.toHaveBeenCalled();
		expect(customerState(config, undefined, true, 6)).toMatchObject({
			plans: [],
			canCheckout: false,
			status: "seat_limit_exceeded",
		});
		for (const patch of [
			{ livemode: true },
			{ tiers_mode: "volume" },
			{ billing_scheme: "per_unit" },
			{ tiers: undefined },
			{ tiers: [{ ...price.tiers[0], up_to: 2 }, price.tiers[1]] },
			{ tiers: [price.tiers[0], { ...price.tiers[1], flat_amount: 1200 }] },
			{ tiers: [{ ...price.tiers[0], unit_amount: 1 }, price.tiers[1]] },
		]) {
			const calls = mocked({ ...price, ...patch });
			await expect(
				startCheckout(
					config,
					account,
					plan.product,
					"owner@example.test",
					project.primaryOrigin,
					"key",
					2,
				),
			).rejects.toThrow();
			expect(calls).toHaveBeenCalledTimes(1);
		}
	});
	it("requires a paid matching invoice or explicit active trial before using provider quantities", async () => {
		const read = async (
			sub: unknown = subscription,
			payment: unknown = invoice,
		) => {
			mocked({ data: [sub] }, price, payment);
			return reconcile(config, account);
		};
		expect(await read()).toMatchObject({ status: "active", purchasedSeats: 3 });
		expect(
			await read({ ...subscription, status: "trialing", trial_end: end }),
		).toMatchObject({ status: "active", purchasedSeats: 3 });
		for (const patch of [
			{ pending_update: {} },
			{ status: "past_due" },
			{ status: "canceled" },
			{ status: "trialing" },
			{ latest_invoice: null },
			{ items: { has_more: false, data: [item, item] } },
		])
			expect(
				(await read({ ...subscription, ...patch })).purchasedSeats,
			).toBeNull();
		await expect(
			read(subscription, { ...invoice, livemode: true }),
		).rejects.toMatchObject({ statusCode: 502 });
		for (const patch of [
			{ customer: "other" },
			{ status: "open" },
			{ amount_remaining: 1 },
			{ parent: {} },
			{ lines: { has_more: true, data: [line] } },
			{ lines: { has_more: false, data: [{ ...line, quantity: 2 }] } },
		])
			expect(
				(await read(subscription, { ...invoice, ...patch })).purchasedSeats,
			).toBeNull();
	});
	it("keeps plan ceilings independent of the provider quantity", () => {
		const over = { ...account, purchasedSeats: 10 };
		expect(customerState(config, over, true, 5)).toMatchObject({
			active: true,
			seatLimit: 5,
		});
		expect(customerState(config, over, true, 6)).toMatchObject({
			active: false,
			seatLimit: 5,
			status: "seat_limit_exceeded",
			entitlements: [],
		});
		expect(customerState(config, account, true, 4)).toMatchObject({
			canPreviewSeats: true,
			status: "insufficient_seats",
		});
		expect(customerState(config, account, false, 4)).not.toHaveProperty(
			"canPreviewSeats",
		);
	});
	/** @see https://docs.stripe.com/api/invoices/create_preview */
	it("previews an immediate invoice without updating Stripe, or exposing provider identifiers", async () => {
		const http = mocked(subscription, price, preview);
		const quote = await previewSeatIncrease(config, account, plan, 4);
		expect(quote).toEqual({
			mode: "test",
			amountDueMinor: 600,
			currency: "usd",
			previousSeats: 3,
			targetSeats: 4,
			effectiveAt: expect.any(String),
		});
		expect(
			http.mock.calls.map(([url, init]) => [
				String(url).split("/v1/")[1],
				init?.method,
			]),
		).toEqual([
			["subscriptions/sub_team", "GET"],
			["prices/price_team?expand[0]=tiers", "GET"],
			["invoices/create_preview", "POST"],
		]);
		const body = new URLSearchParams(String(http.mock.calls.at(-1)?.[1]?.body));
		expect(body.get("subscription_details[items][0][quantity]")).toBe("4");
		expect(body.get("subscription_details[proration_date]")).toBe(
			String(Date.parse(quote.effectiveAt) / 1000),
		);
		for (const patch of [
			{ currency: "eur" },
			{ amount_due: -1 },
			{ lines: invoice.lines },
			{ customer: "foreign" },
			{ status: "open" },
			{ livemode: true },
			{ parent: {} },
			{ id: "in_final" },
		]) {
			mocked(subscription, price, { ...preview, ...patch });
			await expect(
				previewSeatIncrease(config, account, plan, 4),
			).rejects.toThrow();
		}
	});
});
