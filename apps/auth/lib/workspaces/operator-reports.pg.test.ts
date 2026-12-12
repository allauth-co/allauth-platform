import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Kysely, PostgresDialect } from "kysely";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { AuthEnvironment } from "../configuration";
import { defaultSecurityPolicy } from "../control/security-policy";
import type { ControlDatabase } from "../control/types";
import {
	webhookCreateInput,
	webhookSignature,
} from "../control/webhook-contract";
import {
	deliverPendingWebhooks,
	redactedWebhookEnvelope,
} from "../control/webhook-delivery";
import { sealLegacyUnversionedRecord } from "../legacy-encrypted-record";
import { projectRegistryPool } from "../projects/registry";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { requireWorkspaceActor } from "./authorization";
import {
	listWorkspaceReports,
	readWorkspaceReport,
	saveWorkspaceReports,
} from "./operator-reports";

const connection = process.env.ALLAUTH_BACKEND_TEST_DATABASE_URL;
const fresh = () => "allauth_project_" + randomUUID().replaceAll("-", "");
const schema = fresh(),
	other = fresh();
const principal = (id: string) => ({
	user: { id, name: id, email: id + "@example.test", emailVerified: true },
	session: { id, userId: id },
});
const owner = principal("owner"),
	member = principal("member"),
	admin = principal("admin"),
	root = principal("root");
const edit = {
	memberId: "m-member",
	environmentId: "alpha",
	analytics: true,
	audit: false,
	revision: null,
};
const storeKey = randomUUID();
const secret = "whsec_" + btoa("s".repeat(32));

describe.skipIf(!connection)(
	"workspace reports and signed redacted delivery",
	() => {
		const databaseName =
			"allauth_workspace_" + randomUUID().replaceAll("-", "");
		let administrator: Pool;
		let db: Pool;
		let env: AuthEnvironment;
		let realm: ControlDatabase;
		const save = (input: unknown = edit, actor = owner) =>
			saveWorkspaceReports(actor, "team", input, env);
		const list = (actor = member) => listWorkspaceReports(actor, "team", env);
		const read = (
			report = "analytics",
			actor = member,
			environmentId = "alpha",
			workspaceId = "team",
		) =>
			readWorkspaceReport(
				actor,
				workspaceId,
				new URLSearchParams({ report, environmentId }),
				db,
			);
		const migration = (name: string) =>
			readFileSync(
				new URL(`../../migrations/${name}.sql`, import.meta.url),
				"utf8",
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
			administrator = new Pool({ connectionString: connection, max: 1 });
			await administrator.query(`CREATE DATABASE "${databaseName}"`);
			url.pathname = "/" + databaseName;
			env = {
				DATABASE_URL: url.href,
				ALLAUTH_AUTH_SECRET: randomUUID(),
				ALLAUTH_AUTH_URL: "https://operator.example.test",
			};
			db = projectRegistryPool(env);
			realm = new Kysely({
				dialect: new PostgresDialect({
					pool: new Pool({
						connectionString: url.href,
						options: "-c search_path=" + schema,
					}),
				}),
			});
			const client = await db.connect();
			try {
				await client.query(`CREATE SCHEMA "${schema}";CREATE SCHEMA "${other}";
			CREATE TABLE public."allauthWorkspace" (id text PRIMARY KEY,protected boolean);
			CREATE TABLE public."allauthProject" (id text PRIMARY KEY,name text,environment text,"workspaceId" text,"schemaName" text);
			CREATE TABLE public."allauthWorkspaceMember" (id text PRIMARY KEY,"workspaceId" text,"userId" text,role text);
			INSERT INTO public."allauthWorkspace" VALUES ('team',false),('outside',false),('reserved',true);
			INSERT INTO public."allauthProject" VALUES
				('alpha','App','development','team','${schema}'),('beta','App','production','team','${other}'),
				('external','Other','production','outside','${other}');`);
				for (const current of ["public", schema, other]) {
					await client.query(`SET search_path TO "${current}"`);
					for (const name of [
						"001-initial-auth",
						"002-control-plane",
						"004-webhooks",
						"005-free-plugins",
						"006-analytics",
						"045-workspace-operators",
					])
						await client.query(migration(name));
				}
				await client.query("SET search_path TO public");
			} finally {
				client.release();
			}
			for (const id of ["owner", "admin", "member", "outsider", "root"]) {
				await db.query(
					`INSERT INTO public."user" (id,name,email,"emailVerified",role) VALUES ($1,$1,$2,true,$3)`,
					[id, id + "@example.test", id === "root" ? "admin" : "user"],
				);
				await db.query(
					`INSERT INTO public."session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$1,$1,now()+interval '1 hour',now())`,
					[id],
				);
			}
			await db.query(
				`INSERT INTO "${schema}"."user" (id,name,email,"emailVerified","publicMetadata") VALUES ('sensitive-id','Sensitive','private@example.test',true,'{"details":"sensitive"}')`,
			);
			await db.query(
				`INSERT INTO "${schema}"."allauthSecurityPolicy" VALUES ('default',$1,now())`,
				[JSON.stringify({ ...defaultSecurityPolicy, logRetentionDays: 7 })],
			);
		});
		beforeEach(async () => {
			await db.query(`TRUNCATE public."allauthWorkspaceMember",public."allauthEvent",public."allauthAudit",
			"${schema}"."allauthEvent","${schema}"."allauthWebhookEndpoint","${other}"."allauthEvent" CASCADE;
			INSERT INTO public."allauthWorkspaceMember" VALUES ('m-owner','team','owner','owner'),('m-admin','team','admin','admin'),('m-member','team','member','member'),('m-external','outside','outsider','member');
			UPDATE public."session" SET "impersonatedBy"=NULL,"expiresAt"=now()+interval '1 hour';`);
		});
		afterAll(async () => {
			if (realm) await realm.destroy();
			if (db) await db.end();
			if (administrator) {
				await dropClosedFixtureDatabase(administrator, databaseName);
				await administrator.end();
			}
		});
		it("defaults to no access and keeps the project management boundary intact", async () => {
			expect(await list()).toEqual({
				manage: false,
				environments: [],
				grants: [],
			});
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
			await expect(save(edit, member)).rejects.toMatchObject({
				statusCode: 403,
			});
			await save();
			expect(await list()).toMatchObject({
				manage: false,
				environments: [{ id: "alpha", analytics: true, audit: false }],
				grants: [],
			});
			const report = await read();
			expect(report).toMatchObject({ metrics: { all: { value: 1 } } });
			expect(JSON.stringify(report)).not.toMatch(
				/sensitive-id|private@example/,
			);
			await expect(
				requireWorkspaceActor(member, "team", env),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(read("audit")).rejects.toMatchObject({ statusCode: 403 });
			await expect(read("analytics", member, "beta")).rejects.toMatchObject({
				statusCode: 403,
			});
			await expect(
				read("analytics", member, "alpha", "outside"),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(read("revenue")).rejects.toThrow();
			for (const actor of [owner, admin, root])
				expect(await read("audit", actor)).toMatchObject({ events: [] });
		});
		it("limits member and environment targets and rejects stale concurrent writes", async () => {
			for (const change of [
				{ memberId: "m-owner" },
				{ memberId: "m-external" },
				{ environmentId: "external" },
			])
				await expect(save({ ...edit, ...change })).rejects.toMatchObject({
					statusCode: 404,
				});
			await expect(
				listWorkspaceReports(root, "reserved", env),
			).rejects.toMatchObject({ statusCode: 403 });
			await save(edit, admin);
			await expect(save()).rejects.toMatchObject({ statusCode: 409 });
			const current = (await list(owner)).grants[0]!;
			await save({ ...current, analytics: false, audit: false });
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
			expect(
				(
					await db.query(
						`SELECT count(*) FROM public."allauthEvent" WHERE type='workspace.reports.updated'`,
					)
				).rows[0].count,
			).toBe("2");
		});
		it("rechecks live sessions, revokes grants on role changes and never resurrects removed memberships", async () => {
			await save();
			await db.query(
				`UPDATE public."session" SET "impersonatedBy"='owner' WHERE id='member'`,
			);
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
			await db.query(
				`UPDATE public."session" SET "impersonatedBy"=NULL,"expiresAt"=now()-interval '1 hour' WHERE id='member'`,
			);
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
			await db.query(`UPDATE public."session" SET "expiresAt"=now()+interval '1 hour';
			UPDATE public."allauthWorkspaceMember" SET role='admin' WHERE id='m-member';
			UPDATE public."allauthWorkspaceMember" SET role='member' WHERE id='m-member'`);
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
			await save();
			await db.query(`DELETE FROM public."allauthWorkspaceMember" WHERE id='m-member';
			INSERT INTO public."allauthWorkspaceMember" VALUES ('new','team','member','member')`);
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
		});
		it("honors retention and excludes identifiers, custom suffixes, profiles, metadata and neighboring events", async () => {
			await save({ ...edit, analytics: false, audit: true });
			await db.query(`INSERT INTO "${schema}"."allauthEvent" (id,type,outcome,"actorId","userId","ipAddress","userAgent","createdAt",metadata)
			VALUES ('sensitive','admin.private@example.test','blocked','secret','sensitive-id','192.0.2.5','secret',now(),'{"reason":"private"}'),
			('old','auth.sign-in','success',null,null,null,null,now()-interval '8 days','{}');
			INSERT INTO "${other}"."allauthEvent" (id,type,outcome,"createdAt") VALUES ('other','user.updated','success',now())`);
			const report = await read("audit");
			expect(report).toEqual({
				retentionDays: 7,
				more: false,
				events: [
					{
						type: "admin.event",
						outcome: "blocked",
						createdAt: expect.any(String),
					},
				],
			});
			await expect(read()).rejects.toMatchObject({ statusCode: 403 });
		});
		it("dedicates a signed endpoint to a redacted projection while preserving ordinary delivery", async () => {
			const url = "https://hooks.example.test/receive";
			expect(
				webhookCreateInput.safeParse({
					url,
					eventTypes: ["audit.redacted", "*"],
				}).success,
			).toBe(false);
			expect(
				webhookCreateInput.safeParse({ url, eventTypes: ["audit.redacted"] })
					.success,
			).toBe(true);
			const key = sealLegacyUnversionedRecord(secret, storeKey);
			await db.query(
				`INSERT INTO "${schema}"."allauthWebhookEndpoint" (id,url,"eventTypes","encryptedSecret")
			VALUES ('logs',$1,'["audit.redacted"]',$2),('profile',$1,'["user.created"]',$2)`,
				[url, key],
			);
			await db.query(`INSERT INTO "${schema}"."allauthEvent" (id,type,outcome,"actorId","userId","ipAddress","userAgent","createdAt",metadata)
			VALUES ('private-reference','user.created','success','private-actor','sensitive-id','192.0.2.5','private-agent',now(),'{"reason":"private"}');
			INSERT INTO "${other}"."allauthEvent" (id,type,outcome,"createdAt") VALUES ('other','user.created','success',now())`);
			const rows = (
				await db.query(
					`SELECT "endpointId","eventId",payload FROM "${schema}"."allauthWebhookDelivery"`,
				)
			).rows;
			expect(rows).toHaveLength(2);
			const redacted = rows.find((row) => row.endpointId === "logs");
			expect(redacted?.eventId).toMatch(/^[a-f0-9]{64}$/);
			expect(JSON.stringify(redacted)).not.toMatch(
				/private|sensitive|ipAddress|userId|metadata|actorId/,
			);
			expect(
				rows.find((row) => row.endpointId === "profile")?.payload.data.user
					.email,
			).toBe("private@example.test");
			await db.query(
				`UPDATE "${schema}"."allauthWebhookDelivery" SET payload=jsonb_set(payload,'{data,event,actorId}','"private-actor"') WHERE "endpointId"='logs'`,
			);
			const sent: { headers: Record<string, string>; body: string }[] = [];
			const delivered = await deliverPendingWebhooks({
				database: realm,
				secret: storeKey,
				resolver: async () => [{ address: "93.184.216.34", family: 4 }],
				transport: async ({ headers, body }) => {
					sent.push({ headers, body });
					return 200;
				},
			});
			expect(delivered.delivered).toBe(2);
			const log = sent.find((row) => !JSON.parse(row.body).data.user)!;
			expect(log.body).not.toMatch(/private|sensitive|actorId|email|userAgent/);
			expect(log.headers["webhook-signature"]).toBe(
				await webhookSignature(
					secret,
					log.headers["webhook-id"]!,
					log.headers["webhook-timestamp"]!,
					log.body,
				),
			);
			expect(JSON.parse(log.body)).toEqual(
				redactedWebhookEnvelope(redacted?.payload),
			);
		});
	},
);
