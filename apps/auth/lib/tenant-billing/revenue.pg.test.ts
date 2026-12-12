import { createHmac, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Kysely, PostgresDialect } from "kysely";
import { Pool } from "pg";
import {
	afterAll,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { queryRevenueHistory } from "../control/revenue-history";
import type { ControlDatabase } from "../control/types";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import type { Binding } from "./configuration";
import {
	activate,
	customerReference,
	readIntegration,
	updateIntegration,
} from "./configuration";
import { initialSettings, settingsPatch } from "./settings";
import { receiveNotice } from "./webhook";

const connection = process.env.ALLAUTH_BACKEND_TEST_DATABASE_URL;
const schema = "allauth_project_" + randomUUID().replaceAll("-", "");
const project: Binding = {
	id: randomUUID(),
	slug: "revenue-test",
	schemaName: schema,
	environment: "development",
	primaryOrigin: "https://app.example.test",
	workspaceId: "workspace",
};
const env = {
	ALLAUTH_AUTH_SECRET: randomUUID(),
	ALLAUTH_AUTH_URL: "https://auth.example.test",
};
const reference = customerReference(project, { userId: "owner" });
const secret = "fake-stripe-notice-secret";
const settings = {
	...initialSettings,
	enabled: true,
	provider: "stripe",
	plans: [{ code: "pro", label: "Pro", product: "price_example" }],
};
const secrets = { apiKey: "sk_test_disposable", webhookSecret: secret };
const intentId = "pi_example";
const timestamp = (date: string) => Date.parse(date) / 1000;
const january = "2024-01-31T23:59:59Z",
	february = "2024-02-01T00:00:00Z";
const charge = (id = intentId, currency = "usd", amount = 12345) => ({
	id: "inpay_" + id,
	object: "invoice_payment",
	livemode: false,
	status: "paid",
	amount_paid: amount,
	currency,
	status_transitions: { paid_at: timestamp(january) },
	payment: {
		type: "payment_intent",
		payment_intent: {
			object: "payment_intent",
			id,
			amount_received: amount,
			currency,
			livemode: false,
			status: "succeeded",
			customer: "cus_example",
		},
	},
	invoice: {
		object: "invoice",
		currency,
		livemode: false,
		id: "in_example",
		customer: "cus_example",
		parent: {
			type: "subscription_details",
			subscription_details: {
				subscription: "sub_example",
				metadata: { allauth_reference: reference },
			},
		},
	},
});
const refund = (
	id: string,
	amount: number,
	status = "succeeded",
	date = february,
) => ({
	id,
	object: "refund",
	payment_intent: intentId,
	currency: "usd",
	created: timestamp(date),
	amount,
	status,
});
const list = (data: unknown[], has_more = false) =>
	Response.json({ object: "list", data, has_more });
function notice({
	id = intentId,
	type = "invoice_payment.paid",
	signature = secret,
	live = false,
	eventId = "evt_" + randomUUID(),
	account,
}: {
	id?: string;
	type?: string;
	signature?: string;
	live?: boolean;
	eventId?: string;
	account?: string;
} = {}) {
	const time = String(Math.floor(Date.now() / 1000));
	const object = type.startsWith("refund.")
		? { object: "refund", id: "re_one", payment_intent: id, amount: 99999 }
		: {
				object: "invoice_payment",
				id: "inpay_" + id,
				payment: { type: "payment_intent", payment_intent: id },
				amount_paid: 88888,
			};
	const body = JSON.stringify({
		object: "event",
		id: eventId,
		type,
		account,
		livemode: live,
		data: { object },
	});
	const mac = createHmac("sha256", signature)
		.update(time + "." + body)
		.digest("hex");
	return new Request("https://auth.example.test/webhook", {
		method: "POST",
		headers: { "stripe-signature": "t=" + time + ",v1=" + mac },
		body,
	});
}

describe.skipIf(!connection)(
	"Stripe revenue with a signed trigger and isolated provider reads",
	() => {
		const databaseName = "allauth_billing_" + randomUUID().replaceAll("-", "");
		let admin: Pool;
		let db: Pool;
		let reader: ControlDatabase;
		const send = async (input?: Parameters<typeof notice>[0]) =>
			receiveNotice(
				notice(input),
				db,
				project,
				activate(await readIntegration(db, env, project), project),
			);
		const read = (
			from = "2024-01-01",
			to = "2024-02-29",
			projectId: string | null = project.id,
		) => queryRevenueHistory(reader, projectId, { from, to });
		const fetchFixture = vi.fn<typeof fetch>();
		const receipt = (payment = charge(), refunds: unknown[] = []) =>
			fetchFixture
				.mockResolvedValueOnce(list([payment]))
				.mockResolvedValueOnce(list(refunds));
		const save = (version: number, enable: boolean, apiKey = secrets.apiKey) =>
			updateIntegration(
				db,
				env,
				project,
				"owner",
				settingsPatch.parse({
					version,
					revenueReporting: enable,
					settings,
					secrets: { ...secrets, apiKey },
				}),
			);

		beforeAll(async () => {
			const url = new URL(connection!);
			if (
				url.hostname !== "127.0.0.1" ||
				!["55583/allauth_test", "58554/allauth_machine_test"].includes(
					url.port + url.pathname,
				)
			)
				throw new Error("An isolated local test database is required.");
			admin = new Pool({ connectionString: connection, max: 1 });
			await admin.query(`CREATE DATABASE "${databaseName}"`);
			url.pathname = "/" + databaseName;
			db = new Pool({
				connectionString: url.href,
				options: "-c timezone=Australia/Sydney",
			});
			reader = new Kysely({ dialect: new PostgresDialect({ pool: db }) });
			await db.query(`CREATE TABLE public."allauthProject" (id text PRIMARY KEY,environment text);
			CREATE SCHEMA "${schema}";
			CREATE TABLE "${schema}"."allauthEvent" (id text,type text,outcome text,"actorId" text,"targetId" text,"createdAt" timestamptz,metadata jsonb);`);
			await db.query(
				"INSERT INTO public.\"allauthProject\" VALUES ($1,'development'),('other','production')",
				[project.id],
			);
			for (const name of [
				"028-tenant-billing",
				"037-tenant-subscription-terms",
				"043-tenant-revenue",
			])
				await db.query(
					readFileSync(
						new URL(`../../migrations/${name}.sql`, import.meta.url),
						"utf8",
					),
				);
			vi.stubGlobal("fetch", fetchFixture);
		});
		beforeEach(async () => {
			fetchFixture
				.mockReset()
				.mockRejectedValue(new Error("Unexpected provider request"));
			await db.query('TRUNCATE public."allauthTenantIntegration" CASCADE');
			await save(0, true);
			await db.query(
				`UPDATE public."allauthTenantIntegration" SET "revenueEnabledAt"='2024-01-01T00:00:00Z'`,
			);
			await db.query(
				`INSERT INTO public."allauthTenantCustomer" ("projectId",provider,reference,"customerId",status)
			VALUES ($1,'stripe',$2,'cus_example','none')`,
				[project.id, reference],
			);
		});
		afterAll(async () => {
			vi.unstubAllGlobals();
			if (reader) await reader.destroy();
			if (admin) {
				await dropClosedFixtureDatabase(admin, databaseName);
				await admin.end();
			}
		});

		it("uses only reconciled amounts and keeps independent currencies, UTC periods and refund dates", async () => {
			receipt(charge(), [
				refund("re_one", 500),
				refund("re_two", 100, "succeeded", january),
				refund("re_three", 50, "pending"),
				refund("re_four", 200, "failed"),
			]);
			await send();
			receipt(charge("pi_japan", "jpy", 1200));
			await send({ id: "pi_japan" });
			const result = await read();
			expect(result).toMatchObject({
				status: "observed",
				live: false,
				pendingRefunds: 1,
				currencies: [
					{
						currency: "JPY",
						payments: 1,
						refunds: 0,
						gross: "1200",
						refunded: "0",
						net: "1200",
					},
					{
						currency: "USD",
						payments: 1,
						refunds: 2,
						gross: "12345",
						refunded: "600",
						net: "11745",
					},
				],
			});
			expect((await read("2024-02-01")).currencies).toEqual([
				{
					currency: "USD",
					payments: 0,
					refunds: 1,
					gross: "0",
					refunded: "500",
					net: "-500",
				},
			]);
			expect((await read("2024-01-01", "2024-01-31")).currencies[1]?.net).toBe(
				"12245",
			);
			expect((await read("2024-01-01", "2024-01-30")).status).toBe("waiting");
			expect((await read(undefined, undefined, "other")).status).toBe(
				"unsupported",
			);
			expect((await read(undefined, undefined, null)).status).toBe(
				"unsupported",
			);
			expect(JSON.stringify(result)).not.toMatch(
				/pi_example|cus_example|sk_test|allauth_reference|re_one/,
			);
			expect(
				(await db.query('SELECT status FROM public."allauthTenantCustomer"'))
					.rows[0]?.status,
			).toBe("none");
			const requests = fetchFixture.mock.calls.map(
				([url]) => new URL(String(url)),
			);
			expect(requests[0]?.pathname).toBe("/v1/invoice_payments");
			expect(requests[0]?.searchParams.get("payment[payment_intent]")).toBe(
				intentId,
			);
			expect(requests[1]?.searchParams.get("payment_intent")).toBe(intentId);
			expect(
				fetchFixture.mock.calls.every(([, config]) => config?.method === "GET"),
			).toBe(true);
		});

		it("reconciles out-of-order refunds, identical deliveries, distinct retries and refund failures without double counting", async () => {
			for (const event of [
				{ type: "refund.created" },
				{ eventId: "evt_repeat" },
				{ eventId: "evt_repeat" },
				{ type: "refund.updated" },
			]) {
				receipt(charge(), [refund("re_one", 700)]);
				await send(event);
			}
			expect((await read()).currencies[0]).toMatchObject({
				payments: 1,
				refunds: 1,
				refunded: "700",
			});
			receipt(charge(), [refund("re_one", 700, "failed")]);
			await send({ type: "refund.failed" });
			expect((await read()).currencies[0]).toMatchObject({
				payments: 1,
				refunds: 0,
				net: "12345",
			});
		});

		it("rejects unsigned and wrong-mode deliveries, bypassing disabled, unrelated or connected-account events", async () => {
			for (const options of [{ signature: "wrong" }, { live: true }])
				await expect(send(options)).rejects.toMatchObject({ statusCode: 403 });
			await send({ type: "checkout.session.completed" });
			await send({ account: "acct_other" });
			expect((await save(1, false)).revenueEnabledAt).toBeNull();
			await send();
			expect((await read()).status).toBe("disabled");
			expect(fetchFixture).not.toHaveBeenCalled();
		});

		it("requires the exact provider customer, subscription reference and single fully allocated payment", async () => {
			const wrongCustomer = charge();
			wrongCustomer.invoice.customer =
				wrongCustomer.payment.payment_intent.customer = "cus_unknown";
			const wrongReference = charge();
			wrongReference.invoice.parent.subscription_details.metadata.allauth_reference =
				"aa_" + "a".repeat(40);
			const split = charge();
			split.amount_paid = 28;
			for (const items of [
				[wrongCustomer],
				[wrongReference],
				[split],
				[charge(), charge()],
				[{ ...charge(), livemode: true }],
				[{ ...charge(), currency: "eur" }],
			]) {
				fetchFixture.mockResolvedValueOnce(list(items));
				await send();
			}
			expect(fetchFixture).toHaveBeenCalledTimes(6);
			expect((await read()).status).toBe("waiting");
		});

		it("withholds totals for incomplete refunds and recovers from a successful replacement snapshot", async () => {
			for (const response of [
				list([refund("re_one", 4)], true),
				list([refund("re_one", 4), refund("re_one", 4)]),
				list([refund("re_one", 50000)]),
				list([{ ...refund("re_one", 10), currency: "eur" }]),
			]) {
				fetchFixture
					.mockResolvedValueOnce(list([charge()]))
					.mockResolvedValueOnce(response);
				await expect(send()).rejects.toMatchObject({ statusCode: 502 });
				expect(await read()).toMatchObject({
					status: "incomplete",
					currencies: [],
				});
			}
			receipt();
			await send();
			expect((await read()).status).toBe("observed");
			expect((await save(1, true)).revenueEnabledAt).toBe(
				"2024-01-01T00:00:00.000Z",
			);
			await save(2, true, "sk_test_different");
			expect((await read()).status).toBe("waiting");
		});
		it("blocks stale totals after a provider error and ignores late superseded refund reads", async () => {
			receipt();
			await send();
			fetchFixture.mockResolvedValueOnce(
				Response.json(
					{ error: { message: "provider failure" } },
					{ status: 503 },
				),
			);
			await expect(send({ type: "refund.created" })).rejects.toMatchObject({
				statusCode: 502,
			});
			expect(await read()).toMatchObject({
				status: "incomplete",
				currencies: [],
			});
			const delayed = Promise.withResolvers<Response>();
			fetchFixture
				.mockResolvedValueOnce(list([charge()]))
				.mockReturnValueOnce(delayed.promise);
			const older = send({ type: "refund.created" });
			await vi.waitFor(() => expect(fetchFixture).toHaveBeenCalledTimes(5));
			receipt(charge(), [refund("re_one", 700, "failed")]);
			await send({ type: "refund.failed" });
			delayed.resolve(list([refund("re_one", 700)]));
			await older;
			expect((await read()).currencies[0]).toMatchObject({
				refunds: 0,
				net: "12345",
			});
		});
	},
);
