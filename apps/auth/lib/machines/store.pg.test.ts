import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createLocalJWKSet, jwtVerify } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { createOwnedProjectEngine } from "../projects/owned-project-engine";
import { adminInput, machineInput, organizationInput } from "./policy";
import { machineSigning } from "./signing";
import { machineStore } from "./store";

const signingEnv = {
	ALLAUTH_AUTH_URL: "https://auth.example.test",
	ALLAUTH_AUTH_SECRET: randomUUID(),
};
const signed = (realm: string) =>
	machineSigning(signingEnv, {
		id: realm.slice(-32),
		schemaName: realm,
		slug: "demo-project",
	});
const connection = process.env.ALLAUTH_BACKEND_TEST_DATABASE_URL;
const owner = {
	user: {
		id: "owner",
		name: "Owner",
		email: "user@example.test",
		emailVerified: true,
	},
	session: { userId: "owner", id: "session" },
};
const scopes = ["invoices:read"];
const limits = { perProject: 3, perOrganization: 1, tokensPerMachine: 3 };
type Store = ReturnType<typeof machineStore>;
const freshSchema = () => "allauth_project_" + randomUUID().replaceAll("-", "");
const schema = freshSchema(),
	other = freshSchema();

describe.skipIf(!connection)(
	"machine identities in isolated PostgreSQL realms",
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
				throw new Error("A local, disposable backend fixture is required.");
			pool = new Pool({ connectionString: connection, max: 4 });
			for (const selected of [schema, other]) {
				const db = await pool.connect();
				try {
					await db.query("BEGIN");
					await db.query(`CREATE SCHEMA "${selected}"`);
					await db.query(`SET LOCAL search_path="${selected}"`);
					const migration = (name: string) =>
						readFileSync(
							new URL("../../migrations/" + name, import.meta.url),
							"utf8",
						);
					await db.query(migration("001-initial-auth.sql"));
					await db.query(
						'ALTER TABLE "user" ADD COLUMN "isAnonymous" boolean DEFAULT false',
					);
					await db.query(migration("034-machine-identities.sql"));
					await db.query(migration("050-machine-signing.sql"));
					await db.query(`INSERT INTO "user"(id,name,email,"emailVerified") VALUES ('owner','Test','user@example.test',true);
					INSERT INTO "session"(id,token,"userId","expiresAt","updatedAt") VALUES ('session','test-user-session','owner',clock_timestamp()+interval '1 hour',now());
					INSERT INTO organization(id,name,slug,"createdAt") VALUES('one','One','one',now()),('two','Two','two',now());
					INSERT INTO member(id,"organizationId","userId",role,"createdAt") VALUES('member','one','owner','owner',now())`);
					await db.query("COMMIT");
				} catch (error) {
					await db.query("ROLLBACK");
					throw error;
				} finally {
					db.release();
				}
			}
		});
		afterAll(async () => {
			if (!pool) return;
			for (const selected of [schema, other])
				await pool.query(`DROP SCHEMA IF EXISTS "${selected}" CASCADE`);
			await pool.end();
		});
		beforeEach(async () => {
			await pool.query(`DELETE FROM "${schema}"."allauthMachinePolicy";
			UPDATE "${schema}".member SET role='owner';
			DELETE FROM "${schema}"."organizationRole";
			UPDATE "${schema}"."user" SET banned=false`);
		});
		async function run<T>(
			callback: (repo: Store) => Promise<T>,
			realm = schema,
		) {
			const db = await pool.connect();
			try {
				await db.query("BEGIN");
				const value = await callback(
					machineStore(db, realm, limits, signed(realm)),
				);
				await db.query("COMMIT");
				return value;
			} catch (error) {
				await db.query("ROLLBACK");
				throw error;
			} finally {
				db.release();
			}
		}
		const admin = (raw: unknown) =>
			run((repo) => repo.administer(adminInput.parse(raw)));
		const operate = (key: string, raw: unknown, bearer = "", realm = schema) =>
			run(
				(repo) => repo.operate(machineInput.parse(raw), { key, bearer }),
				realm,
			);
		const organization = (raw: unknown) =>
			run((repo) =>
				repo.organization(
					organizationInput.parse({
						organizationId: "one",
						...(raw as object),
					}),
					owner,
				),
			);
		async function create(name: string) {
			const result = await admin({
				action: "create",
				name,
				organizationScopes: scopes,
			});
			if (!result.machine || !result.key)
				throw new Error("Machine creation failed");
			return { id: result.machine.id, key: result.key };
		}
		async function setup() {
			await admin({ action: "enable" });
			const source = await create("source"),
				receiver = await create("receiver");
			const edge = { machineId: source.id, audience: receiver.id };
			const issue = { action: "issue", audience: receiver.id, scopes };
			await admin({ action: "grant", ...edge, scopes });
			const mint = async () => {
				const issued = await operate(source.key, issue);
				if (!("token" in issued) || !issued.token)
					throw new Error("Missing machine token");
				return issued;
			};
			return { source, receiver, edge, issue, mint };
		}
		const verify = { action: "verify", scopes };
		it("isolates machine JWTs and bounds offline trust through expiry and dedicated key rotation", async () => {
			const { source, receiver, issue, mint } = await setup();
			const request = { ...issue, action: "issueJwt" };
			await expect(operate(source.key, request)).rejects.toMatchObject({
				statusCode: 403,
			});
			const configure = {
				action: "signingKey",
				kid: null,
				enabled: true,
				confirm: true,
			};
			await admin(configure);
			await expect(admin(configure)).rejects.toMatchObject({ statusCode: 409 });
			const binding = signed(schema);
			async function keys() {
				const db = await pool.connect();
				try {
					return await binding.current(db);
				} finally {
					db.release();
				}
			}
			const first = await keys();
			expect(first).not.toHaveProperty("d");
			await expect(
				operate(source.key, { ...request, scopes: ["invoices:write"] }),
			).rejects.toMatchObject({ statusCode: 403 });
			const issued = await operate(source.key, request);
			if (!("token" in issued) || !issued.token)
				throw new Error("Expected signed token");
			const { token, id } = issued;
			const local = createLocalJWKSet({ keys: [first!] });
			const policy = {
				audience: receiver.id,
				issuer: binding.issuer,
				typ: "allauth-machine+jwt",
				algorithms: ["ES256"],
			};
			const verified = await jwtVerify(token, local, policy);
			expect(verified.payload).toMatchObject({
				sub: source.id,
				jti: id,
				scope: scopes[0],
			});
			expect(verified.payload.exp! - verified.payload.iat!).toBeLessThanOrEqual(
				60,
			);
			for (const alternate of [
				{ issuer: signed(other).issuer },
				{ typ: "at+jwt" },
				{ audience: source.id },
				{ currentDate: new Date(verified.payload.exp! * 1000) },
			])
				await expect(
					jwtVerify(token, local, { ...policy, ...alternate }),
				).rejects.toThrow();
			const verifySigned = { action: "verifyJwt", scopes };
			expect(await operate(receiver.key, verifySigned, token)).toMatchObject({
				machineId: source.id,
				id,
			});
			await expect(operate(receiver.key, verify, token)).rejects.toMatchObject({
				statusCode: 401,
			});
			const opaque = await mint();
			await admin({ ...configure, kid: first!.kid });
			const next = await keys();
			await expect(
				jwtVerify(token, createLocalJWKSet({ keys: [next!] }), policy),
			).rejects.toThrow();
			await expect(
				operate(receiver.key, verifySigned, token),
			).rejects.toMatchObject({ statusCode: 401 });
			expect(await operate(receiver.key, verify, opaque.token)).toMatchObject({
				id: opaque.id,
			});
			await admin({ ...configure, kid: next!.kid, enabled: false });
			expect(await keys()).toBeNull();
			await expect(operate(source.key, request)).rejects.toMatchObject({
				statusCode: 403,
			});
		});

		it("starts disabled, keeps only hashes and verifies exact source, audience, project and scopes", async () => {
			expect(await run((repo) => repo.list())).toMatchObject({
				enabled: false,
				machines: [],
			});
			await expect(create("blocked")).rejects.toMatchObject({
				statusCode: 404,
			});
			const { source, receiver, mint, issue } = await setup();
			const third = await create("stranger");
			await expect(create("excess")).rejects.toMatchObject({ statusCode: 409 });
			await expect(
				operate(source.key, { ...issue, scopes: ["invoices:write"] }),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(operate(third.key, issue)).rejects.toMatchObject({
				statusCode: 403,
			});
			const { token, id } = await mint();
			const engine = createOwnedProjectEngine({
				database: pool,
				project: { schemaName: schema, slug: "test-project" },
				baseURL: "https://auth.example.test",
				basePath: "/api/projects/test-project/auth",
				trustedOrigins: [],
				trustedIP: () => null,
				signingSecret: "disposable-machine-auth-test-only-signing-secret",
				policy: defaultAuthPolicy,
			});
			for (const credential of [token, source.key]) {
				expect(
					await engine.readPrincipal(
						new Headers({ authorization: "Bearer " + credential }),
					),
				).toBeNull();
				expect(
					await engine.readPrincipal(
						new Headers({
							cookie:
								"allauth_project_test-project.session_token=" + credential,
						}),
					),
				).toBeNull();
			}
			expect(await operate(receiver.key, verify, token)).toMatchObject({
				kind: "machine",
				machineId: source.id,
				audience: receiver.id,
				id,
				scopes,
			});
			for (const wrong of [source.key, third.key])
				await expect(operate(wrong, verify, token)).rejects.toMatchObject({
					statusCode: 401,
				});
			await run((repo) => repo.administer({ action: "enable" }), other);
			await expect(
				operate(receiver.key, verify, token, other),
			).rejects.toMatchObject({ statusCode: 401 });
			await expect(
				operate(
					receiver.key,
					{ ...verify, scopes: [...scopes, "invoices:write"] },
					token,
				),
			).rejects.toMatchObject({ statusCode: 401 });
			expect(JSON.stringify(await run((repo) => repo.list()))).not.toMatch(
				/Hash|aamk_|aamt_|aaok_/,
			);
			const rows = (
				await pool.query(
					`SELECT "keyHash" FROM "${schema}"."allauthMachine" UNION ALL SELECT "tokenHash" FROM "${schema}"."allauthMachineToken"`,
				)
			).rows;
			expect(rows.every((row) => /^[a-f0-9]{64}$/.test(row.keyHash))).toBe(
				true,
			);
			expect(
				(await pool.query(`SELECT token FROM "${schema}"."session"`)).rows,
			).toEqual([{ token: "test-user-session" }]);
			await expect(
				operate(third.key, { action: "revoke", id }),
			).rejects.toMatchObject({ statusCode: 404 });
			await operate(source.key, { action: "revoke", id });
			await expect(operate(receiver.key, verify, token)).rejects.toMatchObject({
				statusCode: 401,
			});
		});
		it("serializes quota consumption, respects database expiry and invalidates grants on removal", async () => {
			const { receiver, mint, edge } = await setup();
			const { token, id } = await mint();
			const responses = await Promise.allSettled([mint(), mint(), mint()]);
			expect(
				responses.filter((item) => item.status === "fulfilled"),
			).toHaveLength(2);
			await pool.query(
				`UPDATE "${schema}"."allauthMachineToken" SET "expiresAt"=now() WHERE id=$1`,
				[id],
			);
			await expect(operate(receiver.key, verify, token)).rejects.toMatchObject({
				statusCode: 401,
			});
			const fresh = await mint();
			await admin({ action: "withdraw", ...edge });
			await expect(mint()).rejects.toMatchObject({ statusCode: 403 });
			await admin({ action: "grant", ...edge, scopes });
			await expect(
				operate(receiver.key, verify, fresh.token),
			).rejects.toMatchObject({ statusCode: 401 });
		});
		it("rotates once, fences stale keys and expires all grants on project disable", async () => {
			const { source, receiver, mint } = await setup();
			const { token } = await mint();
			const rotate = { action: "rotate", id: receiver.id, version: 1 };
			const changed = await admin(rotate);
			await expect(admin(rotate)).rejects.toMatchObject({ statusCode: 409 });
			for (const key of [receiver.key, changed.key!])
				await expect(operate(key, verify, token)).rejects.toMatchObject({
					statusCode: 401,
				});
			const after = await mint();
			await expect(
				operate(receiver.key, verify, after.token),
			).rejects.toMatchObject({ statusCode: 401 });
			await expect(
				operate(changed.key!, verify, after.token),
			).resolves.toMatchObject({ kind: "machine" });
			await admin({ action: "revoke", id: source.id });
			await expect(
				operate(changed.key!, verify, after.token),
			).rejects.toMatchObject({ statusCode: 401 });
			await admin({ action: "disable", confirm: true });
			await admin({ action: "enable" });
			expect(await run((repo) => repo.list())).toMatchObject({
				enabled: true,
				machines: [],
				grants: [],
			});
		});
		it("requires current organization authority and an explicit audience and permission for every operation", async () => {
			const { source, receiver } = await setup();
			const createKey = {
				action: "create",
				name: "Data import",
				audience: receiver.id,
				scopes,
			};
			await expect(
				organization({ ...createKey, organizationId: "two" }),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				organization({ ...createKey, scopes: ["invoices:write"] }),
			).rejects.toMatchObject({ statusCode: 403 });
			const key = await organization(createKey);
			if (!("credential" in key) || !key.credential)
				throw new Error("Expected an organization key");
			const id = key.credential.id;
			await expect(organization(createKey)).rejects.toMatchObject({
				statusCode: 409,
			});
			const check = {
				action: "verifyOrganizationKey",
				organizationId: "one",
				scopes,
			};
			expect(await operate(receiver.key, check, key.key)).toMatchObject({
				kind: "organization",
				id,
				organizationId: "one",
				scopes,
			});
			await expect(
				operate(receiver.key, { ...check, organizationId: "two" }, key.key),
			).rejects.toMatchObject({ statusCode: 401 });
			await expect(operate(source.key, check, key.key)).rejects.toMatchObject({
				statusCode: 401,
			});
			await expect(
				operate(
					receiver.key,
					{ ...check, scopes: ["invoices:write"] },
					key.key,
				),
			).rejects.toMatchObject({ statusCode: 401 });
			await pool.query(`UPDATE "${schema}".member SET role='admin'`);
			await expect(organization({ action: "list" })).rejects.toMatchObject({
				statusCode: 403,
			});
			await pool.query(
				`INSERT INTO "${schema}"."organizationRole"(id,role,"organizationId",permission) VALUES ('custom','observer','one',$1)`,
				[JSON.stringify({ apiKey: ["read"] })],
			);
			await pool.query(`UPDATE "${schema}".member SET role='observer'`);
			const items = await organization({ action: "list" });
			expect(items).toMatchObject({ keys: [{ id }] });
			expect(JSON.stringify(items)).not.toMatch(/keyHash|aaok_/);
			await expect(
				organization({ action: "rotate", id }),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				organization({ action: "revoke", id }),
			).rejects.toMatchObject({ statusCode: 403 });
			await pool.query(`UPDATE "${schema}".member SET role='owner'`);
			const replacement = await organization({ action: "rotate", id });
			if (!("key" in replacement) || !replacement.key)
				throw new Error("Expected a replacement");
			await expect(operate(receiver.key, check, key.key)).rejects.toMatchObject(
				{ statusCode: 401 },
			);
			await expect(
				operate(receiver.key, check, replacement.key),
			).resolves.toMatchObject({ id });
			await organization({ action: "revoke", id });
			await expect(
				operate(receiver.key, check, replacement.key),
			).rejects.toMatchObject({ statusCode: 401 });
			await pool.query(`UPDATE "${schema}"."user" SET banned=true`);
			await expect(organization(createKey)).rejects.toMatchObject({
				statusCode: 403,
			});
			const log = await pool.query(`SELECT * FROM "${schema}"."allauthAudit"`);
			expect(log.rowCount).toBe(3);
			expect(JSON.stringify(log.rows)).not.toMatch(/aaok_|aamk_|aamt_/);
		});
	},
);
