import { createHash, createHmac, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { projectPostgresFixture } from "../testing/project-postgres-fixture";
import { assertOwnedProjectAgentAdmission } from "./owned-project-agent-admission";
import { createOwnedProjectEngine } from "./owned-project-engine";

const fixture = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const origin = "https://agent-tasks.fixture.example";
const secret = "disposable-agent-tasks-session-signing-secret";
const slug = "agent-tasks";
const basePath = `/api/projects/${slug}/auth`;
const audience = origin + basePath;
const schemaName = "allauth_project_" + randomUUID().replaceAll("-", "");
const scopes = [
	"allauth.profile.read",
	"allauth.organizations.read",
	"allauth.sessions.summary",
];
const reason = "Check my account and current organization memberships.";

function sessionCookie(id: string) {
	const signature = createHmac("sha256", secret).update(id).digest("base64");
	return `__Secure-allauth_project_${slug}.session_token=${encodeURIComponent(id + "." + signature)}`;
}

describe.skipIf(!existsSync(fixture))(
	"delegated tasks in a disposable project",
	() => {
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		let admin: Pool;
		let db: Pool;
		let engine: ReturnType<typeof createOwnedProjectEngine>;
		let created = false;
		beforeAll(async () => {
			const record = JSON.parse(readFileSync(fixture, "utf8")) as {
				container: string;
				DATABASE_URL: string;
			};
			const url = projectPostgresFixture(record);
			admin = new Pool({ connectionString: url.href, max: 1 });
			await admin.query(`CREATE DATABASE "${name}"`);
			created = true;
			url.pathname = "/" + name;
			db = new Pool({
				connectionString: url.href,
				options: "-c search_path=" + schemaName,
				max: 5,
			});
			await db.query(`CREATE SCHEMA "${schemaName}"`);
			for (const migration of [
				"001-initial-auth",
				"002-control-plane",
				"005-free-plugins",
				"035-agent-task-consent",
			]) {
				await db.query(
					readFileSync(
						new URL("../../migrations/" + migration + ".sql", import.meta.url),
						"utf8",
					),
				);
			}
			engine = createOwnedProjectEngine({
				database: db,
				project: { slug, schemaName },
				baseURL: origin,
				basePath,
				signingSecret: secret,
				trustedOrigins: [],
				trustedIP: () => "192.0.2.14",
				policy: defaultAuthPolicy,
				agentHosts: true,
			});
			await db.query(`INSERT INTO "user"(id,name,email,"emailVerified",role,"privateMetadata") VALUES
		 ('owner','Alex','alex@example.test',true,'user','{"hidden":true}'),('other','Robin','robin@example.test',true,'user',null)`);
			await db.query(
				`INSERT INTO "organization"(id,name,slug,"createdAt") VALUES ('org','Member project','joined',now()),('third','Other','not-joined',now())`,
			);
			await db.query(
				`INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ('one','org','owner','member',now()),('two','third','other','admin',now())`,
			);
		});
		afterAll(async () => {
			await db?.end();
			if (created) await dropClosedFixtureDatabase(admin, name);
			await admin?.end();
		});

		async function browser(id = "owner", age = 0) {
			const token = randomUUID();
			await db.query(
				`INSERT INTO "session"(id,token,"userId","createdAt","updatedAt","expiresAt") VALUES ($1,$1,$2,now()-$3*interval '1 minute',now(),now()+interval '1 hour')`,
				[token, id, age],
			);
			return {
				token,
				call: (path: string, body?: object) =>
					call(path, body, { cookie: sessionCookie(token) }),
			};
		}
		function call(
			path: string,
			body?: object,
			headers?: Record<string, string>,
		) {
			return engine.dispatch(
				new Request(audience + path, {
					method: body ? "POST" : "GET",
					headers: {
						origin,
						...headers,
						...(body ? { "content-type": "application/json" } : {}),
					},
					body: body ? JSON.stringify(body) : undefined,
				}),
			);
		}
		async function register() {
			const owner = await browser();
			const host = await generateKeyPair("EdDSA", { extractable: true });
			const agent = await generateKeyPair("EdDSA", { extractable: true });
			const created = await owner.call("/host/create", {
				name: "Personal assistant",
				public_key: await exportJWK(host.publicKey),
			});
			expect(created.status).toBe(200);
			const { hostId } = (await created.json()) as { hostId: string };
			const signed = async (
				path: string,
				body: object,
				agentId?: string,
				extra: Record<string, unknown> = {},
			) => {
				const token = new SignJWT({
					htm: "POST",
					htu: audience + path,
					ath: createHash("sha256")
						.update(JSON.stringify(body))
						.digest("base64url"),
					...(agentId
						? {}
						: { agent_public_key: await exportJWK(agent.publicKey) }),
					...extra,
				})
					.setProtectedHeader({
						alg: "EdDSA",
						typ: agentId ? "agent+jwt" : "host+jwt",
					})
					.setAudience(audience)
					.setIssuer(hostId)
					.setIssuedAt()
					.setExpirationTime("45s")
					.setJti(randomUUID());
				if (agentId) token.setSubject(agentId);
				return {
					authorization:
						"Bearer " +
						(await token.sign(agentId ? agent.privateKey : host.privateKey)),
				};
			};
			const path = "/agent/register";
			const body = { name: "Report assistant", capabilities: scopes, reason };
			const registered = await call(path, body, await signed(path, body));
			expect(registered.status, await registered.clone().text()).toBe(200);
			const { agent_id, task } = (await registered.json()) as {
				agent_id: string;
				task: { task_id: string; status: string };
			};
			expect(task.status).toBe("pending");
			const machine = async (
				path: string,
				body: object,
				extra?: Record<string, unknown>,
			) => call(path, body, await signed(path, body, agent_id, extra));
			const task_id = task.task_id;
			const proof = (path: string, body: object) =>
				signed(path, body, agent_id);
			const catalog = async (path: string) =>
				call(path, undefined, {
					authorization:
						"Bearer " +
						(await new SignJWT({})
							.setProtectedHeader({ alg: "EdDSA", typ: "host+jwt" })
							.setIssuer(hostId)
							.setAudience(audience)
							.setIssuedAt()
							.setExpirationTime("45s")
							.sign(host.privateKey)),
				});
			const decide = (action = "approve", capabilities = scopes) =>
				owner.call("/agent/tasks/decide", { task_id, action, capabilities });
			const execute = (capability: string, extra?: Record<string, unknown>) =>
				machine(
					"/capability/execute",
					{ capability, arguments: { task_id } },
					extra,
				);
			const readSession = async (path = "/agent/session") =>
				call(path, undefined, {
					authorization:
						"Bearer " +
						(await new SignJWT({})
							.setProtectedHeader({ alg: "EdDSA", typ: "agent+jwt" })
							.setIssuer(hostId)
							.setSubject(agent_id)
							.setAudience(audience)
							.setIssuedAt()
							.setExpirationTime("45s")
							.setJti(randomUUID())
							.sign(agent.privateKey)),
				});
			return {
				owner,
				catalog,
				machine,
				task_id,
				decide,
				execute,
				agent_id,
				proof,
				readSession,
			};
		}
		it("requires review of the exact scopes by the fresh owner and returns only approved projections", async () => {
			const task = await register();
			const { owner, task_id, decide, execute } = task;
			expect(await (await task.readSession()).json()).toBeNull();
			expect(
				await (await task.readSession("/agent/status")).json(),
			).toMatchObject({ user_id: null });
			const token = (
				await task.proof("/agent/introspect", {})
			).authorization.slice(7);
			expect(
				await (await call("/agent/introspect", { token })).json(),
			).toMatchObject({ active: true, user_id: null });
			expect(
				await (await task.machine("/agent/tasks/status", { task_id })).json(),
			).toMatchObject({ status: "pending" });
			expect(
				await (await task.catalog("/capability/list?catalog=tasks")).json(),
			).toMatchObject({ capabilities: scopes.map((name) => ({ name })) });
			expect(await (await task.catalog("/capability/list")).json()).toEqual({
				capabilities: [],
				has_more: false,
			});
			expect((await execute(scopes[0])).status).toBe(403);
			const other = await browser("other");
			expect(await (await other.call("/agent/tasks")).json()).toMatchObject({
				tasks: [],
			});
			expect(
				(
					await other.call("/agent/tasks/decide", {
						task_id,
						action: "approve",
						capabilities: scopes,
					})
				).status,
			).toBe(404);
			const stale = await browser("owner", 6);
			expect(
				(
					await stale.call("/agent/tasks/decide", {
						task_id,
						action: "approve",
						capabilities: scopes,
					})
				).status,
			).toBe(403);
			expect((await decide("approve", [scopes[0]])).status).toBe(400);
			expect((await decide()).status).toBe(200);
			expect(await (await task.readSession()).json()).toBeNull();
			expect((await decide()).status).toBe(409);
			expect(
				(await execute(scopes[0], { capabilities: [scopes[2]] })).status,
			).toBe(403);
			expect((await execute(scopes[0], { ath: undefined })).status).toBe(401);
			const response = await execute(scopes[0]);
			expect(await response.json()).toEqual({
				result: { id: "owner", name: "Alex" },
			});
			const orgs = await execute(scopes[1]);
			expect(await orgs.json()).toEqual({
				result: {
					organizations: [
						{
							id: "org",
							name: "Member project",
							slug: "joined",
							role: "member",
						},
					],
				},
			});
			expect((await execute(scopes[0])).status).toBe(403);
			const results = await Promise.all([
				execute(scopes[2]),
				execute(scopes[2]),
			]);
			expect(results.map((result) => result.status).sort()).toEqual([200, 403]);
			expect(await (await owner.call("/agent/tasks")).json()).toMatchObject({
				tasks: [{ task_id, status: "completed", reason, capabilities: scopes }],
				analytics: { executions: 3 },
			});
			await assertOwnedProjectAgentAdmission(db, schemaName);
		});
		it("enforces proof replay, denial, new requests and user revocation", async () => {
			const task = await register();
			expect((await task.decide("deny")).status).toBe(200);
			expect((await task.execute(scopes[0])).status).toBe(403);
			const path = "/agent/request-capability";
			const body = { capabilities: [scopes[0]], reason };
			const headers = await task.proof(path, body);
			const response = await call(path, body, headers);
			expect(response.status).toBe(200);
			const { task_id } = (await response.json()) as { task_id: string };
			expect((await call(path, body, headers)).status).toBe(401);
			expect(
				(
					await task.owner.call("/agent/tasks/decide", {
						task_id,
						action: "approve",
						capabilities: [scopes[0]],
					})
				).status,
			).toBe(200);
			expect(
				(await task.owner.call("/agent/tasks/revoke", { task_id })).status,
			).toBe(200);
			expect(
				(
					await task.machine("/capability/execute", {
						capability: scopes[0],
						arguments: { task_id },
					})
				).status,
			).toBe(403);
			expect(
				await (await task.machine("/agent/tasks/status", { task_id })).json(),
			).toMatchObject({ status: "revoked" });
			const next = await task.machine(path, body);
			const rotating = ((await next.json()) as { task_id: string }).task_id;
			expect(
				(
					await task.owner.call("/agent/tasks/decide", {
						task_id: rotating,
						action: "approve",
						capabilities: [scopes[0]],
					})
				).status,
			).toBe(200);
			await db.query(
				`UPDATE "agent" SET "activatedAt"=statement_timestamp() WHERE id=$1`,
				[task.agent_id],
			);
			expect(
				await (
					await task.machine("/agent/tasks/status", { task_id: rotating })
				).json(),
			).toMatchObject({ status: "revoked" });
		});
		it("stops execution when the approving session ends, the grant expires or the account is disabled", async () => {
			for (const cause of ["sign-out", "expiry", "disabled"]) {
				const task = await register();
				expect((await task.decide()).status).toBe(200);
				if (cause === "sign-out")
					await db.query('DELETE FROM "session" WHERE id=$1', [
						task.owner.token,
					]);
				if (cause === "expiry")
					await db.query(
						`UPDATE "allauthAgentTask" SET "expiresAt"=now()-interval '1 second' WHERE id=$1`,
						[task.task_id],
					);
				if (cause === "disabled")
					await db.query(`UPDATE "user" SET banned=true WHERE id='owner'`);
				try {
					expect((await task.execute(scopes[0])).status).toBe(403);
				} finally {
					await db.query(`UPDATE "user" SET banned=false WHERE id='owner'`);
				}
			}
		});
	},
);
