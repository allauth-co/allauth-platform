import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Pool } from "pg";
import { createElement } from "react";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { projectEmailEnvironment } from "../configuration";
import { sendAuthEmail } from "../email/send";
import { createPlatformSessionIssuer } from "../platform-session-issuance";
import { platformCredentialRealm } from "../projects/credential-realm";
import { createOwnedProjectControl } from "../projects/owned-project-control";
import { createProjectEngineStore } from "../projects/owned-project-engine-store";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { recordDelivery } from "./delivery";
import { defaultPolicy } from "./policy";
import { saveServiceSetting } from "./storage";

const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const sydney = "192.0.2.1";
const london = "10.0.0.1";

// One IPv4 search node, two synthetic cities and only the metadata read by
// mmdb-lib. The first address bit selects one of the two records. No real
// location mappings, database licence or third-party lookup are involved.
function syntheticCityFile() {
	const text = (value: string) => [
		0x40 + value.length,
		...new TextEncoder().encode(value),
	];
	const coordinate = (value: number) => {
		const bytes = new Uint8Array(8);
		new DataView(bytes.buffer).setFloat64(0, value);
		return [0x68, ...bytes];
	};
	const city = (latitude: number, longitude: number, radius: number) => [
		0xe1,
		...text("location"),
		0xe3,
		...text("latitude"),
		...coordinate(latitude),
		...text("longitude"),
		...coordinate(longitude),
		...text("accuracy_radius"),
		0xa1,
		radius,
	];
	const left = city(51.51, -0.12, 20);
	const right = city(-33.87, 151.21, 10);
	const first = 1 + 16; // One node followed by a 16-byte data separator.
	return new Uint8Array([
		0,
		0,
		first,
		0,
		0,
		first + left.length,
		...new Uint8Array(16),
		...left,
		...right,
		0xab,
		0xcd,
		0xef,
		...new TextEncoder().encode("MaxMind.com"),
		0xe4,
		...text("database_type"),
		...text("GeoLite2-City"),
		...text("ip_version"),
		0xa1,
		4,
		...text("node_count"),
		0xc1,
		1,
		...text("record_size"),
		0xa1,
		24,
	]);
}

describe.skipIf(!existsSync(marker))(
	"realm monitoring in disposable PostgreSQL",
	() => {
		const name = "allauth_workspace_" + randomUUID().replaceAll("-", "");
		const userId = randomUUID();
		const issuer = "https://auth.fixture.example";
		const env = {
			ALLAUTH_GEOIP_DATABASE: join(tmpdir(), name + ".mmdb"),
			DATABASE_URL: "",
		};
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
			env.DATABASE_URL = url.href;
			database = new Pool({ connectionString: url.href });
			store = createProjectEngineStore(database, "public");
			for (const file of [
				"001-initial-auth",
				"002-control-plane",
				"005-free-plugins",
				"029-managed-services",
				"030-auth-methods",
				"031-travel",
			])
				await database.query(
					readFileSync(
						new URL("../../migrations/" + file + ".sql", import.meta.url),
						"utf8",
					),
				);
			await database.query(
				`INSERT INTO public."user" (id,name,email,"emailVerified",role)
			VALUES ($1,'Fixture','fixture@example.com',true,'admin')`,
				[userId],
			);
			writeFileSync(env.ALLAUTH_GEOIP_DATABASE, syntheticCityFile(), {
				flag: "wx",
				mode: 0o600,
			});
			return () => unlinkSync(env.ALLAUTH_GEOIP_DATABASE);
		});
		afterAll(async () => {
			if (database) {
				await database.end();
				await dropClosedFixtureDatabase(admin, name);
			}
			await admin?.end();
		});
		it("monitors only opted-in primary sign-ins and preserves sessions if the monitor fails", async () => {
			const sessions = createPlatformSessionIssuer({
				issuer,
				signingSecret: "fixture-signing-key",
				env,
				trustedIP: (request) => request.headers.get("x-real-ip"),
			});
			const signIn = (ip: string, path = "/sign-in/email") =>
				store.transaction((client) =>
					sessions.issue(client, {
						path,
						userId,
						lifetime: 300,
						request: new Request(issuer, { headers: { "x-real-ip": ip } }),
					}),
				);
			const alerts = () =>
				database.query(`SELECT "userId","ipAddress","userAgent",metadata
			FROM "allauthEvent" WHERE type='security.impossible-travel'`);
			await signIn(london);
			expect(
				(await database.query('SELECT * FROM "allauthTravel"')).rows,
			).toHaveLength(0);
			const optIn = (version: number) =>
				store.transaction((client) =>
					saveServiceSetting(client, "platform", {
						version,
						policy: { ...defaultPolicy, travel: true },
					}),
				);
			await optIn(0);
			await signIn(sydney);
			await signIn(london, "/change-password");
			expect((await alerts()).rows).toHaveLength(0);
			expect(
				(
					await database.query(
						'SELECT latitude, longitude, radius FROM "allauthTravel"',
					)
				).rows,
			).toEqual([{ latitude: -34, longitude: 151, radius: 10 }]);
			await signIn(london);
			expect((await alerts()).rows).toEqual([
				{
					userId,
					ipAddress: null,
					userAgent: null,
					metadata: { signal: "impossible-travel", monitor: true },
				},
			]);
			await optIn(1);
			await signIn(sydney);
			expect((await alerts()).rows).toHaveLength(1);
			await database.query('ALTER TABLE "allauthTravel" RENAME TO unavailable');
			const { id } = await signIn(london);
			expect(
				(await database.query("SELECT id FROM session WHERE id=$1", [id])).rows,
			).toEqual([{ id }]);
		});
		it("keeps masked delivery outcomes in the sending environment, including failures", async () => {
			const schema = "allauth_project_" + randomUUID().replaceAll("-", "");
			await database.query(`CREATE TABLE public."allauthProject" (slug text PRIMARY KEY, "schemaName" text);
			INSERT INTO public."allauthProject" VALUES ('example-production','${schema}');
			CREATE SCHEMA "${schema}";
			CREATE TABLE "${schema}"."allauthDelivery" (LIKE public."allauthDelivery" INCLUDING ALL)`);
			const send = vi
				.fn()
				.mockResolvedValueOnce({})
				.mockRejectedValueOnce(new Error("private-error"));
			const sender = projectEmailEnvironment(
				{ ...env, EMAIL: { send } },
				"example-production",
			);
			const message = {
				to: "alice@example.com",
				subject: "Private",
				react: createElement("p", null, "Private content"),
			};
			await sendAuthEmail(sender, message);
			await expect(sendAuthEmail(sender, message)).rejects.toThrow(
				"Cloudflare email delivery failed.",
			);
			const rows = await database.query(
				`SELECT channel,recipient,provider,status FROM "${schema}"."allauthDelivery" ORDER BY status`,
			);
			expect(rows.rows).toEqual(
				["accepted", "failed"].map((status) => ({
					channel: "email",
					recipient: "a***@e***",
					provider: "cloudflare",
					status,
				})),
			);
			expect(
				(
					await database.query(
						'SELECT * FROM public."allauthDelivery" WHERE recipient=$1',
						["a***@e***"],
					)
				).rows,
			).toEqual([]);
		});
		it("requires fresh administrator authority and respects the log retention window and channel", async () => {
			const sessionId = randomUUID();
			await database.query(
				`INSERT INTO public.session(id,"userId",token,"expiresAt","updatedAt")
			VALUES ($1,$2,$3,NOW()+INTERVAL '1 day',NOW())`,
				[sessionId, userId, randomUUID()],
			);
			await recordDelivery(database, {
				channel: "sms",
				provider: "twilio",
				recipient: "***1234",
				status: "accepted",
			});
			await recordDelivery(database, {
				channel: "email",
				provider: "resend",
				recipient: "target@example.com",
				status: "failed",
			});
			await database.query(`INSERT INTO "allauthDelivery" (id,channel,provider,recipient,status,"createdAt")
			VALUES ('historic','sms','twilio','***5678','accepted',NOW()-INTERVAL '400 days')`);
			const control = createOwnedProjectControl({
				database,
				project: platformCredentialRealm,
				basePath: "/api/auth",
				origin: issuer,
				platformOrigin: issuer,
				trustedIP: () => null,
				readBody: async () => null,
				readProjectSession: async () => null,
				readWorkspacePrincipal: async () => ({
					session: { id: sessionId, userId },
					user: {
						id: userId,
						name: "Fixture",
						email: "fixture@example.com",
						emailVerified: true,
						role: "admin",
					},
				}),
			});
			const path = "/control/logs/delivery";
			const read = (query: string) =>
				control(new Request(issuer + "/api/auth" + path + "?" + query), path);
			const logs = await read("channel=sms");
			expect(logs?.status).toBe(200);
			expect(await logs?.json()).toMatchObject({
				total: 1,
				deliveries: [
					{
						channel: "sms",
						provider: "twilio",
						recipient: "***1234",
						status: "accepted",
					},
				],
			});
			expect((await read("channel=email&scope=user"))?.status).toBe(400);
			expect((await read("channel=other"))?.status).toBe(400);
			expect(
				await (await read("channel=email&status=accepted"))?.json(),
			).toMatchObject({ total: 0, deliveries: [] });
			await database.query(`UPDATE public."user" SET role='user' WHERE id=$1`, [
				userId,
			]);
			expect((await read("channel=email"))?.status).toBe(403);
		});
	},
);
