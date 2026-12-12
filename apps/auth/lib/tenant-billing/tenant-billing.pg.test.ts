import { createHash, createHmac, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { AuthEnvironment } from "../configuration";
import { projectRegistryPool } from "../projects/registry";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import type { Binding } from "./configuration";
import {
	activate,
	customerReference,
	readIntegration,
	updateIntegration,
} from "./configuration";
import { processTenantBillingJobs } from "./jobs";
import { tenantCustomerRequest, usageRequest } from "./routes";
import { settingsPatch } from "./settings";
import { receiveNotice } from "./webhook";

const fixturePath = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const project: Binding = {
	id: randomUUID(),
	slug: "billing-fixture",
	workspaceId: randomUUID(),
	schemaName: "allauth_project_" + randomUUID().replaceAll("-", ""),
	environment: "development",
	primaryOrigin: "https://example.test",
};
const user = {
	id: randomUUID(),
	emailVerified: true,
	name: "Example",
	email: "fixture@example.test",
};
const session = { userId: user.id, id: randomUUID() };
const engine = { readPrincipal: async () => ({ user, session }) };
const jsonRequest = (
	value: unknown,
	key?: string,
	timestamp = String(Math.floor(Date.now() / 1000)),
) => {
	const body = JSON.stringify(value);
	const headers = new Headers({ "content-type": "application/json" });
	if (key) {
		const message = [
			timestamp,
			"POST",
			"/billing",
			createHash("sha256").update(body).digest("hex"),
		].join("\n");
		headers.set("x-allauth-usage-timestamp", timestamp);
		headers.set(
			"x-allauth-usage-signature",
			createHmac("sha256", key).update(message).digest("hex"),
		);
	}
	return new Request("https://example.test/billing", {
		method: "POST",
		headers,
		body,
	});
};

describe.skipIf(!existsSync(fixturePath))(
	"isolated tenant subscriptions, usage and attribution",
	() => {
		const databaseName = "allauth_billing_" + randomUUID().replaceAll("-", "");
		let administrator: Pool;
		let env: AuthEnvironment;
		let db: Pool;
		const fetchFixture = vi.fn<typeof fetch>();
		const schema = project.schemaName;
		const settings = {
			enabled: true,
			provider: "polar",
			plans: [{ code: "pro", label: "Professional", product: "product" }],
			scope: "both",
			site: "",
			features: ["exports"],
			dub: { enabled: true, event: "Sign up" },
		};
		const secrets = {
			apiKey: "polar_fixture_key",
			webhookSecret: "fixture_secret",
			dubToken: "fixture_dub_key",
		};
		const request = (body: unknown) =>
			tenantCustomerRequest(jsonRequest(body), engine, env, project);
		const configure = (
			version: number,
			usageKey: "keep" | "rotate" | "revoke" = "keep",
		) =>
			updateIntegration(
				db,
				env,
				project,
				"owner",
				settingsPatch.parse({ version, settings, secrets, usageKey }),
			);

		beforeAll(async () => {
			const fixture: { container: string; DATABASE_URL: string } = JSON.parse(
				readFileSync(fixturePath, "utf8"),
			);
			const url = new URL(fixture.DATABASE_URL);
			if (
				fixture.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error(
					"Only the isolated local AllAuth fixture is permitted.",
				);
			administrator = new Pool({
				connectionString: fixture.DATABASE_URL,
				max: 1,
			});
			await administrator.query(`CREATE DATABASE "${databaseName}"`);
			url.pathname = "/" + databaseName;
			env = {
				DATABASE_URL: url.toString(),
				ALLAUTH_AUTH_SECRET: randomUUID(),
				ALLAUTH_AUTH_URL: "https://auth.fixture.test",
			};
			db = projectRegistryPool(env);
			await db.query(`CREATE TABLE public."allauthProject"(id text primary key,slug text,environment text,"workspaceId" text,"schemaName" text,"primaryOrigin" text);
			CREATE TABLE public."rateLimit"(id text primary key,"key" text unique,"count" integer,"lastRequest" bigint);
			CREATE SCHEMA "${schema}";
			CREATE TABLE "${schema}"."allauthEvent"(id text primary key,type text,outcome text,"actorId" text,"targetId" text,"createdAt" timestamptz,metadata jsonb);
			CREATE TABLE "${schema}"."user"(id text primary key,"createdAt" timestamptz default now());
			CREATE TABLE "${schema}".member("userId" text,"organizationId" text,role text);`);
			await db.query(
				`INSERT INTO public."allauthProject" VALUES ($1,$2,$3,$4,$5,$6)`,
				[
					project.id,
					project.slug,
					project.environment,
					project.workspaceId,
					schema,
					project.primaryOrigin,
				],
			);
			await db.query(`INSERT INTO "${schema}"."user"(id) VALUES ($1)`, [
				user.id,
			]);
			await db.query(
				`INSERT INTO "${schema}".member VALUES ($1,'org','member')`,
				[user.id],
			);
			await db.query(
				readFileSync(
					new URL("../../migrations/028-tenant-billing.sql", import.meta.url),
					"utf8",
				),
			);
			await db.query(
				readFileSync(
					new URL("../../migrations/043-tenant-revenue.sql", import.meta.url),
					"utf8",
				),
			);
			vi.stubGlobal("fetch", fetchFixture);
		}, 30000);

		afterAll(async () => {
			vi.unstubAllGlobals();
			if (db) await db.end();
			if (administrator)
				try {
					await dropClosedFixtureDatabase(administrator, databaseName);
				} finally {
					await administrator.end();
				}
		});

		it("encrypts credentials, scopes them, checks version and exposes a generated key only on rotation", async () => {
			const saved = await configure(0, "rotate");
			expect(saved.usageKey).toMatch(/^aatu_/);
			expect(JSON.stringify(saved)).not.toContain(secrets.apiKey);
			const stored = JSON.stringify(
				(await db.query('SELECT * FROM public."allauthTenantIntegration"'))
					.rows,
			);
			for (const secret of [...Object.values(secrets), saved.usageKey!])
				expect(stored).not.toContain(secret);
			await expect(
				readIntegration(db, env, { ...project, environment: "production" }),
			).rejects.toThrow();
			expect(
				(await readIntegration(db, env, { ...project, id: randomUUID() }))
					.version,
			).toBe(0);
			await expect(configure(0)).rejects.toMatchObject({ statusCode: 409 });
			expect((await configure(1)).usageKey).toBeUndefined();
		});

		it("limits actions to live, verified subjects and owner-managed organizations", async () => {
			expect(
				await (
					await request({ action: "state", organizationId: "org" })
				).json(),
			).toMatchObject({ canManage: false, canCheckout: false });
			await expect(
				request({ action: "state", organizationId: "other" }),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				request({ action: "checkout", organizationId: "org", plan: "pro" }),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				request({ action: "checkout", plan: "other" }),
			).rejects.toMatchObject({ statusCode: 400 });
			await expect(
				request({ action: "checkout", plan: "pro", userId: "other" }),
			).rejects.toThrow();
			await expect(
				tenantCustomerRequest(
					jsonRequest({ action: "state" }),
					{
						readPrincipal: async () => ({
							user,
							session: { ...session, impersonatedBy: "operator" },
						}),
					},
					env,
					project,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			expect(fetchFixture).not.toHaveBeenCalled();
			await db.query(`UPDATE "${schema}".member SET role='owner'`);
			expect(
				await (
					await request({ action: "state", organizationId: "org" })
				).json(),
			).toMatchObject({ canManage: true, canCheckout: true });
		});

		it("serializes checkouts, reconciles only from provider state, and deduplicates signed webhook receipts", async () => {
			const reference = customerReference(project, { userId: user.id });
			fetchFixture.mockResolvedValueOnce(
				Response.json({
					id: "checkout",
					url: "https://sandbox.polar.sh/checkout",
				}),
			);
			const results = await Promise.allSettled([
				request({ action: "checkout", plan: "pro" }),
				request({ action: "checkout", plan: "pro" }),
			]);
			expect(
				results.filter((item) => item.status === "fulfilled"),
			).toHaveLength(1);
			expect(fetchFixture).toHaveBeenCalledTimes(1);
			expect(
				JSON.parse(String(fetchFixture.mock.calls[0]?.[1]?.body)),
			).toMatchObject({
				external_customer_id: reference,
				products: ["product"],
				success_url: project.primaryOrigin + "/",
			});
			expect(await (await request({ action: "state" })).json()).toMatchObject({
				active: false,
				status: "pending",
			});
			const config = activate(await readIntegration(db, env, project), project);
			const time = String(Math.floor(Date.now() / 1000));
			const raw = JSON.stringify({
				data: { id: "checkout", status: "active" },
			});
			const signature = createHmac("sha256", secrets.webhookSecret)
				.update("notice." + time + "." + raw)
				.digest("base64");
			const notice = () =>
				new Request("https://example.test/webhook", {
					method: "POST",
					headers: {
						"webhook-id": "notice",
						"webhook-timestamp": time,
						"webhook-signature": "v1," + signature,
					},
					body: raw,
				});
			await receiveNotice(notice(), db, project, config);
			await receiveNotice(notice(), db, project, config);
			expect(
				(
					await db.query(
						`SELECT id FROM public."allauthTenantEvent" WHERE kind='webhook'`,
					)
				).rowCount,
			).toBe(1);
			expect(await (await request({ action: "state" })).json()).toMatchObject({
				active: false,
			});
			fetchFixture.mockResolvedValueOnce(
				Response.json({
					id: "customer",
					external_id: reference,
					active_subscriptions: [
						{
							id: "sub",
							product_id: "product",
							status: "active",
							current_period_end: "2099-12-31",
						},
					],
				}),
			);
			expect(await processTenantBillingJobs(env)).toEqual({
				customers: 1,
				events: 0,
			});
			expect(await (await request({ action: "state" })).json()).toMatchObject({
				active: true,
				plan: "pro",
				canOpenPortal: true,
				canCheckout: false,
			});
			expect(
				await (
					await request({ action: "state", organizationId: "org" })
				).json(),
			).toMatchObject({ active: false });
			fetchFixture.mockResolvedValueOnce(
				Response.json({
					customer_portal_url: "https://sandbox.polar.sh/portal",
				}),
			);
			expect(await (await request({ action: "portal" })).json()).toEqual({
				url: "https://sandbox.polar.sh/portal",
			});
		});

		it("authenticates backend usage, retries delivery, deduplicates and revokes a rotated key", async () => {
			const key = (await configure(2, "rotate")).usageKey!;
			const input = {
				action: "usage",
				subject: { userId: user.id },
				feature: "exports",
				value: 4,
				idempotencyKey: "job1",
			};
			await expect(
				usageRequest(jsonRequest(input), env, project),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				usageRequest(jsonRequest(input, key, "1000000000"), env, project),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				usageRequest(jsonRequest(input, "wrong-key"), env, project),
			).rejects.toMatchObject({ statusCode: 403 });
			expect(
				await (
					await usageRequest(jsonRequest(input, key), env, project)
				).json(),
			).toEqual({ queued: true });
			expect(
				await (
					await usageRequest(jsonRequest(input, key), env, project)
				).json(),
			).toEqual({ queued: false });
			fetchFixture.mockResolvedValueOnce(Response.json({}, { status: 503 }));
			await processTenantBillingJobs(env);
			expect(
				(
					await db.query(
						`UPDATE public."allauthTenantEvent" SET "availableAt"=now() WHERE kind='usage' AND attempts=1 AND "completedAt" IS NULL`,
					)
				).rowCount,
			).toBe(1);
			fetchFixture.mockResolvedValueOnce(Response.json({ inserted: 1 }));
			await processTenantBillingJobs(env);
			expect(
				(
					await db.query(
						`SELECT * FROM public."allauthTenantEvent" WHERE kind='usage' AND attempts=2 AND "completedAt" IS NOT NULL AND payload='{}'`,
					)
				).rowCount,
			).toBe(1);
			const last = fetchFixture.mock.calls.at(-1);
			expect(last?.[0]).toBe("https://sandbox-api.polar.sh/v1/events/ingest");
			expect(JSON.parse(String(last?.[1]?.body))).toMatchObject({
				events: [
					{ name: "exports", customer_id: "customer", metadata: { value: 4 } },
				],
			});
			await configure(3, "revoke");
			await expect(
				usageRequest(jsonRequest(input, key), env, project),
			).rejects.toMatchObject({ statusCode: 403 });
		});

		it("tracks only one explicitly consented Dub signup, redacts its payload and rejects delayed signup claims", async () => {
			const lead = { action: "lead", clickId: "attributed", consent: true };
			await expect(request({ ...lead, consent: false })).rejects.toThrow();
			expect(await (await request(lead)).json()).toEqual({ queued: true });
			expect(await (await request(lead)).json()).toEqual({ queued: false });
			fetchFixture.mockResolvedValueOnce(Response.json({ ok: true }));
			await processTenantBillingJobs(env);
			const last = fetchFixture.mock.calls.at(-1);
			expect(last?.[0]).toBe("https://api.dub.co/track/lead");
			expect(JSON.parse(String(last?.[1]?.body))).toEqual({
				eventName: "Sign up",
				clickId: "attributed",
				customerExternalId: customerReference(project, { userId: user.id }),
			});
			expect(
				(
					await db.query(
						`SELECT * FROM public."allauthTenantEvent" WHERE kind='lead' AND payload='{}' AND "completedAt" IS NOT NULL`,
					)
				).rowCount,
			).toBe(1);
			await db.query(
				`UPDATE "${schema}"."user" SET "createdAt"=now()-interval '2 days'`,
			);
			await expect(request(lead)).rejects.toMatchObject({ statusCode: 403 });
		});

		it("serializes exact seat changes even after retries and rejects unsigned subject substitutions", async () => {
			const alternate = { ...project, id: randomUUID(), slug: "seats" };
			await db.query(
				'INSERT INTO public."allauthProject" VALUES ($1,$2,$3,$4,$5,$6)',
				[
					alternate.id,
					alternate.slug,
					alternate.environment,
					alternate.workspaceId,
					schema,
					alternate.primaryOrigin,
				],
			);
			const key = (
				await updateIntegration(
					db,
					env,
					alternate,
					"owner",
					settingsPatch.parse({
						version: 0,
						usageKey: "rotate",
						settings: {
							...settings,
							provider: "commet",
							features: ["members"],
						},
						secrets: { ...secrets, apiKey: "ck_sandbox_fixture" },
					}),
				)
			).usageKey!;
			const reference = customerReference(alternate, { organizationId: "org" });
			await db.query(
				`INSERT INTO public."allauthTenantCustomer" ("projectId",provider,reference,"customerId",status,product,"checkedAt","reconcileAt")
			VALUES ($1,'commet',$2,'customer','active','product',now(),now()+interval '1 hour')`,
				[alternate.id, reference],
			);
			const input = {
				action: "seats",
				subject: { organizationId: "org" },
				feature: "members",
				value: 3,
				idempotencyKey: "first",
			};
			const signed = jsonRequest(input, key);
			const changed = new Request(signed.url, {
				method: "POST",
				headers: signed.headers,
				body: JSON.stringify({ ...input, value: 10 }),
			});
			await expect(usageRequest(changed, env, alternate)).rejects.toMatchObject(
				{ statusCode: 403 },
			);
			await usageRequest(signed, env, alternate);
			await usageRequest(
				jsonRequest({ ...input, value: 4, idempotencyKey: "second" }, key),
				env,
				alternate,
			);
			fetchFixture
				.mockResolvedValueOnce(Response.json({}, { status: 503 }))
				.mockResolvedValueOnce(
					Response.json({ success: true, data: { count: 3 } }),
				)
				.mockResolvedValueOnce(
					Response.json({ success: true, data: { count: 4 } }),
				);
			expect((await processTenantBillingJobs(env)).events).toBe(1);
			expect((await processTenantBillingJobs(env)).events).toBe(0);
			await db.query(
				`UPDATE public."allauthTenantEvent" SET "availableAt"=now() WHERE "projectId"=$1 AND attempts=1`,
				[alternate.id],
			);
			expect((await processTenantBillingJobs(env)).events).toBe(1);
			expect((await processTenantBillingJobs(env)).events).toBe(1);
			expect(
				fetchFixture.mock.calls
					.slice(-3)
					.map(([, init]) => JSON.parse(String(init?.body)).count),
			).toEqual([3, 3, 4]);
		});
	},
);
