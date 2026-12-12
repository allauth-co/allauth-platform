import { createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Binding, Integration } from "./configuration";
import { activate, customerReference, mergeCredentials } from "./configuration";
import type { Customer } from "./provider";
import {
	checkFeature,
	destination,
	openPortal,
	reconcile,
	sendMeter,
	startCheckout,
} from "./provider";
import type { Provider } from "./settings";
import {
	initialSettings,
	meterProviders,
	providers,
	settingsPatch,
} from "./settings";
import { verifiedNotice } from "./webhook";

const project: Binding = {
	id: "project-id",
	workspaceId: "workspace",
	slug: "app",
	environment: "development",
	schemaName: "unused",
	primaryOrigin: "https://fixture.test",
};
const reference = customerReference(project, { userId: "person" });
const customer: Customer = {
	reference,
	customerId: null,
	subscriptionId: null,
	checkoutId: null,
	checkoutUntil: null,
	checkedAt: null,
	product: null,
	periodEnd: null,
	status: "none",
};
const product = "product";
const date = "2099-12-31T00:00:00Z";
const timestamp = Date.parse(date) / 1000;
const subscription = { id: "sub", status: "active" };
const secret = "signing-secret";
const configFor = (provider: Provider) =>
	activate(
		{
			version: 1,
			credentials: {
				apiKey: "fixture_key",
				webhookSecret: secret,
				webhookUser: "user",
			},
			usageKeyHash: null,
			settings: {
				...initialSettings,
				provider,
				site: provider === "chargebee" ? "app-test" : "",
				enabled: true,
				plans: [{ product, code: "pro", label: "Pro" }],
				features: meterProviders.includes(provider) ? ["exports"] : [],
			},
		},
		project,
	);

type Reply = [string, unknown, number?];
const workflows: Record<Provider, Reply[]> = {
	stripe: [
		["https://api.stripe.com/v1/customers", { id: "cus", livemode: false }],
		[
			"/checkout/sessions",
			{ id: "checkout", url: "https://checkout.stripe.com/pay" },
		],
		[
			"/subscriptions?customer=cus&status=all&limit=100",
			{
				data: [
					{
						...subscription,
						customer: "cus",
						livemode: false,
						items: {
							data: [{ price: { id: product }, current_period_end: timestamp }],
						},
					},
				],
			},
		],
		["/billing_portal/sessions", { url: "https://billing.stripe.com/session" }],
	],
	polar: [
		[
			"https://sandbox-api.polar.sh/v1/checkouts/",
			{ id: "checkout", url: "https://sandbox.polar.sh/pay" },
		],
		[
			"/customers/external/" + reference + "/state",
			{
				id: "cus",
				external_id: reference,
				active_subscriptions: [
					{ ...subscription, product_id: product, current_period_end: date },
				],
			},
		],
		[
			"/customer-sessions/",
			{ customer_portal_url: "https://sandbox.polar.sh/session" },
		],
	],
	creem: [
		[
			"https://test-api.creem.io/v1/checkouts",
			{ id: "checkout", checkout_url: "https://test.creem.io/pay" },
		],
		[
			"/checkouts?checkout_id=checkout",
			{
				id: "checkout",
				status: "completed",
				metadata: { allauth_reference: reference },
				customer: "cus",
				subscription: "sub",
			},
		],
		[
			"/subscriptions?subscription_id=sub",
			{
				...subscription,
				product: { id: product },
				customer: { id: "cus" },
				current_period_end_date: date,
			},
		],
		[
			"/customers/billing",
			{ customer_portal_link: "https://test.creem.io/session" },
		],
	],
	chargebee: [
		[
			"https://app-test.chargebee.com/api/v2/hosted_pages/checkout_new_for_items",
			{
				hosted_page: {
					id: "checkout",
					url: "https://app-test.chargebee.com/pay",
				},
			},
		],
		[
			"/subscriptions?customer_id[is]=" + reference + "&limit=100",
			{
				list: [
					{
						subscription: {
							...subscription,
							customer_id: reference,
							subscription_items: [{ item_price_id: product }],
							current_term_end: timestamp,
						},
					},
				],
			},
		],
		[
			"/portal_sessions",
			{
				portal_session: {
					access_url: "https://app-test.chargebee.com/session",
				},
			},
		],
	],
	autumn: [
		[
			"https://api.useautumn.com/v1/billing.attach",
			{
				customer_id: reference,
				payment_url: "https://checkout.stripe.com/pay",
			},
		],
		[
			"/customers.get",
			{
				id: reference,
				subscriptions: [
					{
						...subscription,
						plan_id: product,
						current_period_end: Date.parse(date),
					},
				],
			},
		],
		[
			"/billing.open_customer_portal",
			{ url: "https://billing.stripe.com/session" },
		],
	],
	commet: [
		["https://commet.co/api/v1/customers/" + reference, {}, 404],
		[
			"/customers",
			{
				success: true,
				data: { externalId: reference, id: "cus", livemode: false },
			},
		],
		[
			"/subscriptions",
			{
				success: true,
				data: { id: "sub", checkoutUrl: "https://checkout.commet.co/pay" },
			},
		],
		[
			"/subscriptions/sub",
			{
				success: true,
				data: {
					...subscription,
					customerId: "cus",
					plan: { id: product },
					currentPeriod: { end: date },
				},
			},
		],
		[
			"/portal/sessions",
			{ success: true, data: { portalUrl: "https://commet.co/session" } },
		],
	],
};

afterEach(() => vi.unstubAllGlobals());
describe("application subscription provider contracts", () => {
	it.each(
		providers,
	)("creates a hosted %s checkout, resolves a mapped plan and opens the matching portal", async (provider) => {
		const config = configFor(provider);
		const http = vi.fn<typeof fetch>();
		for (const [, body, status] of workflows[provider])
			http.mockResolvedValueOnce(
				Response.json(body, { status: status ?? 200 }),
			);
		vi.stubGlobal("fetch", http);
		const returnUrl = "https://fixture.test/";
		const checkout = await startCheckout(
			config,
			customer,
			product,
			"person@example.test",
			returnUrl,
			"operation",
		);
		expect(checkout.url).toMatch(/\/pay$/);
		const registered = { ...customer, ...checkout };
		const snapshot = await reconcile(config, registered);
		expect(snapshot).toMatchObject({
			subscriptionId: "sub",
			status: "active",
			product,
			periodEnd: new Date(date),
		});
		const portal = await openPortal(
			config,
			{ ...registered, ...snapshot },
			returnUrl,
		);
		expect(portal).toMatch(/\/session$/);
		for (const [index, [path]] of workflows[provider].entries()) {
			const [url, options] = http.mock.calls[index]!;
			expect(String(url).endsWith(path)).toBe(true);
			expect(String(url)).not.toContain("fixture_key");
			expect(options?.redirect).toBe("error");
			expect(options?.cache).toBe("no-store");
		}
		expect(() =>
			destination(config, "https://not-a-provider.example"),
		).toThrow();
	});
	it("requires transport mode, customer and active period to match", async () => {
		const config = configFor("stripe");
		const http = vi.fn<typeof fetch>();
		for (const [id, live, period] of [
			["other", false, timestamp],
			["cus", true, timestamp],
			["cus", false, 1],
		] as const)
			http.mockResolvedValueOnce(
				Response.json({
					data: [
						{
							...subscription,
							customer: id,
							livemode: live,
							items: { data: [{ price: product, current_period_end: period }] },
						},
					],
				}),
			);
		vi.stubGlobal("fetch", http);
		const account = { ...customer, customerId: "cus" };
		await expect(reconcile(config, account)).rejects.toMatchObject({
			statusCode: 502,
		});
		await expect(reconcile(config, account)).rejects.toMatchObject({
			statusCode: 502,
		});
		expect((await reconcile(config, account)).status).toBe("expired");
	});
	it("sends configured usage, feature checks and exact Commet seat counts", async () => {
		const http = vi.fn<typeof fetch>().mockImplementation(async () =>
			Response.json({
				allowed: true,
				success: true,
				data: { allowed: true },
			}),
		);
		vi.stubGlobal("fetch", http);
		const account = { ...customer, customerId: "cus" };
		for (const provider of ["commet", "autumn"] as const) {
			const config = configFor(provider);
			expect(await checkFeature(config, account, "exports")).toEqual({
				allowed: true,
			});
			await sendMeter(
				config,
				account,
				{ feature: "exports", value: 3 },
				"event",
			);
			await expect(
				sendMeter(
					config,
					account,
					{ feature: "unexpected", value: 5 },
					"other",
				),
			).rejects.toMatchObject({ statusCode: 400 });
		}
		await sendMeter(
			configFor("commet"),
			account,
			{ feature: "exports", value: 10, seats: true },
			"event2",
		);
		expect(
			http.mock.calls.map(([url]) => new URL(String(url)).pathname),
		).toEqual([
			"/api/v1/feature-access/exports",
			"/api/v1/usage/events",
			"/v1/balances.check",
			"/v1/balances.track",
			"/api/v1/seats",
		]);
		expect(http.mock.calls.at(-1)?.[1]?.method).toBe("PUT");
		expect(JSON.parse(String(http.mock.calls.at(-1)?.[1]?.body))).toEqual({
			count: 10,
			customerId: "cus",
			featureCode: "exports",
		});
	});

	it.each([
		"stripe",
		"polar",
		"commet",
		"chargebee",
		"creem",
	] as const)("verifies %s event credentials against the correct payload", (provider) => {
		const config = configFor(provider);
		const raw = JSON.stringify({
			id: "event",
			livemode: false,
			content: { customer: { id: "cus" } },
			object: { customer: "cus" },
			data: {
				object: { customer: "cus" },
				customerId: "cus",
				customer_id: "cus",
			},
		});
		const time = String(Math.floor(Date.now() / 1000));
		const sign = (value: string) => createHmac("sha256", secret).update(value);
		const values = {
			stripe: {
				"stripe-signature":
					"t=" + time + ",v1=" + sign(time + "." + raw).digest("hex"),
			},
			polar: {
				"webhook-timestamp": time,
				"webhook-id": "notice",
				"webhook-signature":
					"v1," + sign("notice." + time + "." + raw).digest("base64"),
			},
			commet: { "x-commet-signature": sign(raw).digest("hex") },
			creem: { "creem-signature": sign(raw).digest("hex") },
			chargebee: { authorization: "Basic " + btoa("user:" + secret) },
		};
		expect(
			verifiedNotice(config, new Headers(values[provider]), raw).customer,
		).toBe("cus");
		expect(() => verifiedNotice(config, new Headers(), raw)).toThrow();
		if (provider !== "chargebee")
			expect(() =>
				verifiedNotice(config, new Headers(values[provider]), raw + " "),
			).toThrow();
	});

	it("uses scoped opaque identities and protects production settings from test keys", () => {
		expect(reference).not.toBe(
			customerReference(project, { organizationId: "person" }),
		);
		expect(reference).not.toBe(
			customerReference({ ...project, id: "other" }, { userId: "person" }),
		);
		const previous: Integration = {
			version: 0,
			settings: initialSettings,
			credentials: {},
			usageKeyHash: null,
		};
		const patch = settingsPatch.parse({
			version: 0,
			settings: configFor("stripe").settings,
			secrets: { apiKey: "rk_test_example", webhookSecret: secret },
		});
		expect(mergeCredentials(previous, patch, project)).toEqual(patch.secrets);
		expect(() =>
			mergeCredentials(
				previous,
				{ ...patch, confirmProduction: true },
				{ ...project, environment: "production" },
			),
		).toThrow();
		expect(() =>
			mergeCredentials(
				previous,
				{ ...patch, secrets: { ...patch.secrets, apiKey: "rk_live_example" } },
				{ ...project, environment: "production" },
			),
		).toThrow();
	});
});
