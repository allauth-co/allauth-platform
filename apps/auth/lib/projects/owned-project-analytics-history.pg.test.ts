import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type {
	RetentionHistory,
	UserHistory,
} from "../control/analytics-history";
import { createOwnedProjectAnalytics } from "./owned-project-analytics";
import { createProjectEngineStore } from "./owned-project-engine-store";
import { isConsoleReadCounter } from "./owned-project-native-admission";

const connection = process.env.ALLAUTH_BACKEND_TEST_DATABASE_URL;
const uniqueSchema = () =>
	"allauth_project_" + randomUUID().replaceAll("-", "");
const adminSchema = uniqueSchema();
const alpha = {
	id: "a",
	slug: "alpha",
	schemaName: uniqueSchema(),
	workspaceId: "wa",
};
const beta = {
	id: "b",
	slug: "beta",
	schemaName: uniqueSchema(),
	workspaceId: "wb",
};
const origin = "https://console.example.test";
const history = "/control/analytics/history";
const retention = "report=retention&from=2024-01-01&to=2024-03-03";
const calendar = "report=user&userId=same&range=7d&end=2024-01-06";

// Keep the real authority checks and row locks, redirecting only their public tables to our isolated schema.
vi.mock("./owned-project-admin-authority", async (importOriginal) => {
	const { lockOwnedProjectWorkspaceAdministrator: lock } =
		await importOriginal<typeof import("./owned-project-admin-authority")>();
	return {
		lockOwnedProjectWorkspaceAdministrator: (
			...[client, project, actor]: Parameters<typeof lock>
		) =>
			lock(
				{
					query: (text, values) =>
						client.query(
							text.replaceAll("public.", `"${adminSchema}".`),
							values,
						),
				},
				project,
				actor,
			),
	};
});

describe.skipIf(!connection)(
	"tenant-scoped retention and daily activity",
	() => {
		let pool: Pool;
		beforeAll(async () => {
			const url = new URL(connection!);
			if (
				url.hostname !== "127.0.0.1" ||
				!["55583/allauth_test", "58554/allauth_machine_test"].includes(
					url.port + url.pathname,
				)
			)
				throw new Error("A disposable local test database is required.");
			pool = new Pool({
				connectionString: connection,
				options: "-c timezone=Australia/Sydney",
			});
			for (const name of [adminSchema, alpha.schemaName, beta.schemaName])
				await pool.query(`CREATE SCHEMA "${name}"`);
			await createProjectEngineStore(pool, adminSchema).transaction(
				async (db) => {
					await db.query(`
				CREATE TABLE "user" (id text,role text,"emailVerified" boolean,banned boolean,"directoryDisabled" boolean,"isAnonymous" boolean);
				INSERT INTO "user" VALUES ('actor','user',true,false,false,false);
				CREATE TABLE "session" (id text,"userId" text,"expiresAt" timestamptz,"impersonatedBy" text);
				INSERT INTO "session" VALUES ('current','actor',now()+interval '1 hour',null),('expired','actor',now()-interval '1 hour',null);
				CREATE TABLE "allauthWorkspace" (id text,protected boolean);
				INSERT INTO "allauthWorkspace" VALUES ('wa',false),('wb',false);
				CREATE TABLE "allauthWorkspaceMember" ("workspaceId" text,"userId" text,role text);
				INSERT INTO "allauthWorkspaceMember" VALUES ('wa','actor','owner'),('wb','actor','member');
				CREATE TABLE "allauthProject" (id text,slug text,"schemaName" text,"workspaceId" text);
				INSERT INTO "allauthProject" VALUES ('a','alpha','${alpha.schemaName}','wa'),('b','beta','${beta.schemaName}','wb');
			`);
				},
			);
			for (const { schemaName } of [alpha, beta]) {
				await createProjectEngineStore(pool, schemaName).transaction(
					async (db) => {
						for (const migration of [
							"001-initial-auth",
							"002-control-plane",
							"005-free-plugins",
							"006-analytics",
						])
							await db.query(
								readFileSync(
									new URL(`../../migrations/${migration}.sql`, import.meta.url),
									"utf8",
								),
							);
						await db.query(`
					UPDATE "allauthAnalyticsCoverage" SET "startedAt"='2023-12-31T12:00:00Z';
					INSERT INTO "user"(id,name,email,"emailVerified","createdAt","updatedAt","isAnonymous") VALUES
						('same','Secret name','private@example.test',true,'2024-01-01T23:59:00Z',now(),false);
				`);
					},
				);
			}
			await createProjectEngineStore(pool, alpha.schemaName).transaction(
				async (db) => {
					await db.query(`
				INSERT INTO "user"(id,name,email,"emailVerified","createdAt","updatedAt","isAnonymous") VALUES
					('old','Old','old@example.test',true,'2023-12-25T03:00:00Z',now(),false),
					('guest','Guest','guest@example.test',true,'2024-01-01T01:00:00Z',now(),true),
					('inactive','Inactive','idle@example.test',true,'2024-01-06T12:00:00Z',now(),false),
					('deleted','Deleted','deleted@example.test',true,'2024-01-07T23:50:00Z',now(),false);
				INSERT INTO organization(id,name,slug,"createdAt") VALUES ('same','Org','org','2024-01-07T17:00:00Z');
				INSERT INTO "allauthAnalyticsActivity" ("entityType","entityId",day,sources) VALUES
					('users','old','2023-12-31',2),
					('users','same','2024-01-01',1),
					('users','same','2024-01-02',7),
					('users','same','2024-01-08',4),
					('users','same','2024-01-09',2),
					('users','same','2024-01-16',2),
					('users','same','2024-02-26',4),
					('users','guest','2024-01-02',1),
					('users','deleted','2024-01-14',2),
					('organizations','same','2024-02-04',4);
				DELETE FROM "user" WHERE id='deleted';
			`);
				},
			);
		});
		afterAll(async () => {
			if (!pool) return;
			for (const schema of [adminSchema, alpha.schemaName, beta.schemaName])
				await pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
			await pool.end();
		});

		function read(
			query: string,
			{
				project = alpha,
				session = "current",
				headers = {},
				host = origin,
			}: {
				project?: typeof alpha;
				session?: string;
				headers?: Record<string, string>;
				host?: string;
			} = {},
		) {
			const basePath = "/api/projects/" + project.slug + "/auth";
			const analytics = createOwnedProjectAnalytics({
				database: pool,
				project,
				origin,
				basePath,
				trustedIP: () => "192.0.2.45",
				workspace: {
					project,
					platformOrigin: origin,
					readWorkspacePrincipal: async () =>
						session
							? {
									session: { id: session, userId: "actor" },
									user: {
										id: "actor",
										name: "Actor",
										email: "actor@example.test",
										emailVerified: true,
									},
								}
							: null,
				},
			});
			return analytics.read(
				new Request(host + basePath + history + "?" + query, { headers }),
				history,
			);
		}
		async function report<T>(params: string) {
			const response = await read(params);
			expect(response?.status).toBe(200);
			expect(response?.headers.get("Cache-Control")).toBe("no-store");
			const result = (await response!.json()) as T;
			expect(JSON.stringify(result)).not.toMatch(
				/Secret name|@example|privateMetadata|deleted/,
			);
			return result;
		}
		it("counts distinct non-guest registrations, including deleted and inactive users, by relative UTC days", async () => {
			const result = await report<RetentionHistory>(retention);
			expect(result).toMatchObject({
				firstCompleteDay: "2024-01-01",
				through: "2024-03-03",
				timezone: "UTC",
			});
			expect(result.cohorts).toHaveLength(9);
			expect(result.cohorts[0]).toEqual({
				from: "2024-01-01",
				to: "2024-01-07",
				size: 3,
				cells: [
					{ week: 1, status: "complete", retained: 2 },
					{ week: 2, status: "complete", retained: 1 },
					{ week: 4, status: "complete", retained: 0 },
					{ week: 8, status: "complete", retained: 1 },
				],
			});
			expect(result.cohorts[1]).toMatchObject({
				size: 0,
				cells: expect.arrayContaining([
					{ week: 1, status: "empty", retained: null },
				]),
			});
			const organizations = await report<RetentionHistory>(
				retention + "&entity=organizations",
			);
			expect(organizations.cohorts[0]?.size).toBe(1);
			expect(
				organizations.cohorts[0]?.cells.map((cell) => cell.retained),
			).toEqual([0, 0, 1, 0]);
		});
		it("clips incomplete weeks and withholds unavailable and immature rates at the selected cutoff", async () => {
			const result = await report<RetentionHistory>(
				"report=retention&from=2023-12-30&to=2024-01-13",
			);
			expect(result.cohorts[0]).toMatchObject({
				from: "2023-12-30",
				to: "2023-12-31",
				size: null,
				cells: expect.arrayContaining([
					{ week: 1, status: "unknown", retained: null },
				]),
			});
			expect(
				result.cohorts[1]?.cells.every(
					(cell) => cell.status === "pending" && cell.retained === null,
				),
			).toBe(true);
			expect(result.cohorts[2]?.to).toBe("2024-01-13");
			const clipped = await report<RetentionHistory>(
				"report=retention&from=2024-01-06&to=2024-01-14",
			);
			expect(clipped.cohorts[0]?.size).toBe(2);
			expect(clipped.cohorts[0]?.cells[0]?.retained).toBe(1);
		});
		it("distinguishes inactive days from missing history, partial collection, pre-account dates and today", async () => {
			const result = await report<UserHistory>(calendar);
			expect(result.days).toHaveLength(7);
			expect(result.days.slice(0, 4)).toEqual([
				{ day: "2023-12-31", status: "before-account", sources: [] },
				{ day: "2024-01-01", status: "complete", sources: ["sign-in"] },
				{
					day: "2024-01-02",
					status: "complete",
					sources: ["sign-in", "session", "mutation"],
				},
				{ day: "2024-01-03", status: "complete", sources: [] },
			]);
			const old = await report<UserHistory>(
				"report=user&userId=old&range=7d&end=2024-01-02",
			);
			expect(old.days[0]?.status).toBe("unknown");
			expect(old.days[4]).toEqual({
				day: "2023-12-31",
				status: "partial",
				sources: ["session"],
			});
			const current = await report<UserHistory>("report=user&userId=same");
			expect(current.days.at(-1)?.status).toBe("in-progress");
			expect(current.through).toBe(current.days.at(-2)?.day);
		});
		it("requires live authority for the selected project and hides unavailable users", async () => {
			for (const options of [
				{ session: "" },
				{ session: "expired" },
				{ project: beta },
				{ headers: { authorization: "Bearer invalid" } },
				{ host: "https://alpha.example.test" },
			])
				expect((await read(calendar, options))?.status).toBe(403);
			for (const userId of ["guest", "deleted", "none"])
				expect((await read(calendar.replace("same", userId)))?.status).toBe(
					404,
				);
			expect(isConsoleReadCounter("192.0.2.45|" + history)).toBe(true);
			expect(
				(
					await read("report=revenue&from=2024-01-01&to=2024-02-28", {
						project: beta,
					})
				)?.status,
			).toBe(403);
		});
		it("keeps identical user IDs isolated and rechecks membership after a change", async () => {
			const role = (value: string) =>
				pool.query(
					`UPDATE "${adminSchema}"."allauthWorkspaceMember" SET role=$1 WHERE "workspaceId"='wb'`,
					[value],
				);
			await role("admin");
			try {
				const response = await read(calendar, { project: beta });
				expect(response?.status).toBe(200);
				const result = (await response!.json()) as UserHistory;
				expect(result.days.every((day) => day.sources.length === 0)).toBe(true);
				const summary = await read(retention, { project: beta });
				expect(
					((await summary!.json()) as RetentionHistory).cohorts[0]?.size,
				).toBe(1);
			} finally {
				await role("member");
			}
			expect((await read(calendar, { project: beta }))?.status).toBe(403);
		});
		it("rejects ambiguous, cross-schema, unbounded and future dates", async () => {
			for (const query of [
				calendar + "&userId=other",
				calendar + "&schemaName=" + beta.schemaName,
				calendar + "&entity=organizations",
				retention + "&userId=same",
				retention.replace("2024-01-01", "2023-01-01"),
				retention.replace("2024-03-03", "9999-02-03"),
				retention.replace("2024-01-01", "2024-02-30"),
				"report=user",
			])
				expect((await read(query))?.status, query).toBe(400);
		});
	},
);
