import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { createProjectEngineStore } from "../projects/owned-project-engine-store";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { checkChallenge, handlePhone } from "./phone";
import { defaultBudget, defaultPolicy } from "./policy";
import {
	readBudget,
	reserveService,
	saveServiceSetting,
	serviceUsage,
} from "./storage";

const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
describe.skipIf(!existsSync(marker))(
	"managed services in disposable PostgreSQL",
	() => {
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		const scope = { realmId: "one", workspaceId: "owner" };
		const env = {
			ALLAUTH_BILLING_ENFORCEMENT_ENABLED: "false",
			ALLAUTH_DEPLOYMENT_MODE: "hosted",
		};
		const now = new Date("2026-12-31T23:59:00Z");
		afterEach(() => {
			vi.unstubAllGlobals();
		});
		let admin: Pool;
		let database: Pool;
		let store: ReturnType<typeof createProjectEngineStore>;
		beforeAll(async () => {
			const fixture = JSON.parse(readFileSync(marker, "utf8"));
			const url = new URL(fixture.DATABASE_URL);
			if (
				fixture.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error("Isolated PostgreSQL fixture required");
			admin = new Pool({ connectionString: url.href });
			await admin.query('CREATE DATABASE "' + name + '"');
			url.pathname = "/" + name;
			database = new Pool({ connectionString: url.href });
			store = createProjectEngineStore(database, "public");
			for (const file of [
				"001-initial-auth",
				"002-control-plane",
				"005-free-plugins",
				"029-managed-services",
				"030-auth-methods",
			])
				await database.query(
					readFileSync(
						new URL("../../migrations/" + file + ".sql", import.meta.url),
						"utf8",
					),
				);
			for (const key of ["one", "two", "third"])
				await store.transaction((tx) =>
					saveServiceSetting(tx, key, {
						version: 0,
						policy: { ...defaultPolicy, sms: true },
					}),
				);
		});
		afterAll(async () => {
			if (database) {
				await database.end();
				await dropClosedFixtureDatabase(admin, name);
			}
			await admin?.end();
		});
		it("reserves the last slot once across environments, rolls back failed reservations and resets at UTC midnight", async () => {
			const reserve = (realmId: string, workspaceId: string, date = now) =>
				store.transaction((tx) =>
					reserveService(tx, env, { realmId, workspaceId }, "sms", date),
				);
			await expect(reserve("one", "owner")).rejects.toMatchObject({
				statusCode: 429,
			});
			const setting = {
				version: 0,
				policy: { ...defaultBudget, sms: { free: 3, pro: 5, total: 4 } },
			};
			await store.transaction((tx) =>
				saveServiceSetting(tx, "budget", setting),
			);
			await expect(
				store.transaction((tx) => saveServiceSetting(tx, "budget", setting)),
			).rejects.toMatchObject({ statusCode: 409 });
			const requests = await Promise.allSettled(
				Array.from({ length: 10 }, (_, i) =>
					reserve(i % 2 ? "one" : "two", "owner"),
				),
			);
			expect(
				requests.filter((result) => result.status === "fulfilled"),
			).toHaveLength(3);
			expect(
				await serviceUsage(database, env, scope.workspaceId, now),
			).toMatchObject({
				resetsAt: "2027-01-01T00:00:00.000Z",
				sms: { used: 3, available: false, limit: 3 },
			});
			await reserve("third", "other");
			await expect(reserve("third", "other")).rejects.toMatchObject({
				statusCode: 429,
			});
			await reserve("one", "owner", new Date("2027-01-01T00:00:00Z"));
			await expect(
				store.transaction((tx) =>
					reserveService(
						tx,
						{ ...env, ALLAUTH_DEPLOYMENT_MODE: "self-hosted" },
						scope,
						"sms",
						now,
					),
				),
			).resolves.toBeUndefined();
		});
		const configured = {
			...env,
			ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
			ALLAUTH_TWILIO_ACCOUNT_SID: "AC" + "0".repeat(32),
			ALLAUTH_TWILIO_AUTH_TOKEN: "fixture",
			ALLAUTH_TWILIO_VERIFY_SERVICE_SID: "VA" + "0".repeat(32),
			ALLAUTH_TURNSTILE_SITE_KEY: "site",
			ALLAUTH_TURNSTILE_SECRET_KEY: "fixture",
		};
		const site = "https://customer.example";
		it("enrols only on the original verified session, consumes once, and delegates sign-in to MFA", async () => {
			await database.query(
				`INSERT INTO "user"(id,name,email,"emailVerified","twoFactorEnabled") VALUES ('person','Example','user@example.test',true,true)`,
			);
			await database.query(
				`INSERT INTO "session"(id,token,"userId","expiresAt","updatedAt") SELECT n,n,'person',now()+interval '1 day',now() FROM unnest(ARRAY['s1','s2']) n`,
			);
			let token = "";
			let n = 0;
			const transport = vi.fn(async (url: string, init: RequestInit) => {
				const checking = url.endsWith("/VerificationCheck");
				const body = init.body as URLSearchParams;
				return Response.json({
					sid: checking
						? body.get("VerificationSid")
						: "VE" + String(++n).padStart(32, "0"),
					status: body.get("Code") === "123456" ? "approved" : "pending",
					service_sid: configured.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
				});
			});
			vi.stubGlobal("fetch", transport);
			const finish = vi.fn(async () =>
				Response.json({ twoFactorRedirect: true }),
			);
			const call = (path: string, body: unknown, origin = site) =>
				handlePhone({
					store,
					env: configured,
					scope,
					signingSecret: "k".repeat(32),
					trustedIP: null,
					finish,
					request: new Request(origin + path, {
						method: "POST",
						headers: { origin },
					}),
					path,
					body,
					current: async (client) => {
						const row = token && (await store.session(token, 0, client));
						return row ? { ...row, token } : null;
					},
				});
			const phone = "+61400000000";
			const send = (purpose: string) =>
				call("/phone-number/send-otp", { phone, purpose });
			expect((await send("enroll")).status).toBe(403);
			expect((await send("sign-in")).status).toBe(200);
			expect(transport).not.toHaveBeenCalled();
			token = "s1";
			const enrol = {
				id: ((await (await send("enroll")).json()) as { id: string }).id,
				code: "123456",
			};
			token = "s2";
			expect((await call("/phone-number/verify", enrol)).status).toBe(400);
			token = "s1";
			expect((await call("/phone-number/verify", enrol)).status).toBe(200);
			expect(
				await (await call("/phone-number/status", {})).json(),
			).toMatchObject({ suffix: "0000" });
			token = "";
			const proof = {
				id: ((await (await send("sign-in")).json()) as { id: string }).id,
				code: "123456",
			};
			expect(
				(await call("/sign-in/phone-number", proof, "https://other.example"))
					.status,
			).toBe(400);
			expect(
				(await call("/sign-in/phone-number", { ...proof, code: "000000" }))
					.status,
			).toBe(400);
			const results = await Promise.all(
				[1, 2].map(() => call("/sign-in/phone-number", proof)),
			);
			expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
			expect(finish).toHaveBeenCalledTimes(1);
			expect(
				JSON.stringify(
					(await database.query('SELECT * FROM "allauthPhone"')).rows,
				),
			).not.toContain(phone);
			expect(
				(await database.query('SELECT recipient FROM "allauthDelivery"')).rows,
			).toEqual([{ recipient: "***0000" }, { recipient: "***0000" }]);
			token = "s1";
			expect((await call("/phone-number/remove", {})).ok).toBe(true);
			expect(
				(await database.query('SELECT * FROM "allauthPhone"')).rowCount,
			).toBe(0);
		});
		it("denies a second context for an existing Verify request, and rechecks policy during provider I/O", async () => {
			await database.query(
				`INSERT INTO "user"(id,name,email,"emailVerified") VALUES ('owner','Ada','owner@example.test',true)`,
			);
			await database.query(
				`INSERT INTO "session"(id,token,"userId","expiresAt","updatedAt") SELECT n,n,'owner',now()+interval '1 day',now() FROM unnest(ARRAY['first','second']) AS n`,
			);
			const secondScope = { ...scope, realmId: "two" };
			let token = "first";
			const finish = vi.fn();
			const sid = "VE" + "b".repeat(32);
			const call = (path: string, body: unknown) =>
				handlePhone({
					store,
					env: configured,
					scope: secondScope,
					signingSecret: "q".repeat(32),
					trustedIP: "192.0.2.11",
					request: new Request(site + path, {
						method: "POST",
						headers: { origin: site },
					}),
					path,
					body,
					finish,
					current: async (tx) => {
						const active = await store.session(token, 0, tx);
						return active ? { ...active, token } : null;
					},
				});
			const service = configured.ALLAUTH_TWILIO_VERIFY_SERVICE_SID;
			const transport = vi.fn(async (url: string) => {
				if (url.endsWith("/VerificationCheck")) {
					await store.transaction((tx) =>
						saveServiceSetting(tx, secondScope.realmId, {
							version: 1,
							policy: defaultPolicy,
						}),
					);
					await store.transaction((tx) =>
						saveServiceSetting(tx, secondScope.realmId, {
							version: 2,
							policy: { ...defaultPolicy, sms: true },
						}),
					);
					return Response.json({
						service_sid: service,
						sid,
						status: "approved",
					});
				}
				return Response.json({ service_sid: service, sid, status: "pending" });
			});
			vi.stubGlobal("fetch", transport);
			const send = async () =>
				(
					(await (
						await call("/phone-number/send-otp", {
							purpose: "enroll",
							phone: "+61411111112",
						})
					).json()) as { id: string }
				).id;
			const first = await send();
			token = "second";
			const second = await send();
			expect(
				(await call("/phone-number/verify", { id: second, code: "123456" }))
					.status,
			).toBe(400);
			expect(transport).toHaveBeenCalledTimes(2);
			token = "first";
			expect(
				(await call("/phone-number/verify", { id: first, code: "123456" }))
					.status,
			).toBe(403);
			expect(
				(
					await database.query(
						'SELECT 1 FROM "allauthPhone" WHERE "userId"=$1',
						["owner"],
					)
				).rowCount,
			).toBe(0);
			expect(finish).not.toHaveBeenCalled();
		});
		it("returns the same monthly limit before a destination lookup or a provider call", async () => {
			const transport = vi.fn();
			vi.stubGlobal("fetch", transport);
			const key = "quota-only";
			await store.transaction((tx) =>
				saveServiceSetting(tx, key, {
					version: 0,
					policy: { ...defaultPolicy, sms: true },
				}),
			);
			await store.transaction(async (tx) =>
				saveServiceSetting(tx, "budget", {
					version: (await readBudget(tx)).version,
					policy: defaultBudget,
				}),
			);
			const path = "/phone-number/send-otp";
			const result = await handlePhone({
				store,
				env: { ...configured, ALLAUTH_DEPLOYMENT_MODE: "hosted" },
				scope: { ...scope, realmId: key },
				signingSecret: "e".repeat(32),
				trustedIP: "192.0.2.12",
				request: new Request(site + path, {
					method: "POST",
					headers: { origin: site },
				}),
				path,
				body: { purpose: "sign-in", phone: "+61411111113" },
				finish: vi.fn(),
				current: async () => null,
			});
			expect(result.status).toBe(429);
			expect(transport).not.toHaveBeenCalled();
		});
		it("requires an action and exact origin for enabled registration challenges", async () => {
			await store.transaction((tx) =>
				saveServiceSetting(tx, scope.realmId, {
					version: 1,
					policy: { ...defaultPolicy, challenge: true },
				}),
			);
			const check = (token: string) =>
				checkChallenge(
					{ store, scope, env: configured },
					new Request(site, {
						headers: { origin: site, "x-allauth-challenge": token },
					}),
					"register",
				);
			const transport = vi
				.fn()
				.mockResolvedValueOnce(
					Response.json({
						success: true,
						hostname: "customer.example",
						action: "sms",
					}),
				)
				.mockResolvedValueOnce(
					Response.json({
						success: true,
						hostname: "customer.example",
						action: "register",
					}),
				);
			vi.stubGlobal("fetch", transport);
			expect((await check(""))?.status).toBe(403);
			expect((await check("one"))?.status).toBe(403);
			expect(await check("two")).toBeNull();
			expect(transport).toHaveBeenCalledTimes(2);
		});
	},
);
