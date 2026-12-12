import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { hash } from "bcryptjs";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AccountSecurity } from "../auth-policy/policy";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { projectPostgresFixture } from "../testing/project-postgres-fixture";
import { createOwnedProjectEngine } from "./owned-project-engine";
import type { ProjectSession } from "./owned-project-engine-store";
import { createProjectEngineStore } from "./owned-project-engine-store";

const fixture = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const origin = "https://security.fixture.example";
const secret = "disposable-sign-in-session-fixture-secret";
const slug = "session-security";
const basePath = "/api/projects/" + slug + "/auth";
const schemaName = "allauth_project_" + randomUUID().replaceAll("-", "");
const password = "local-fixture-account-password";
const email = "alex@example.test";
const alias = "alternate@example.test";
const login = { email, password };
const lockout = { maxFailures: 3, windowSeconds: 600, blockSeconds: 300 };

function cookies(response: Response) {
	return response.headers
		.getSetCookie()
		.filter((value) => !value.includes("Max-Age=0"))
		.map((value) => value.split(";", 1)[0])
		.join("; ");
}

async function sessionDocument(response: Response) {
	return (await response.json()) as { session: ProjectSession };
}

describe.skipIf(!existsSync(fixture))("opt-in project account controls", () => {
	const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
	let admin: Pool;
	let db: Pool;
	let created = false;
	let address = 0;

	beforeAll(async () => {
		const record = JSON.parse(readFileSync(fixture, "utf8")) as {
			container: string;
			DATABASE_URL: string;
		};
		const url = projectPostgresFixture(record);
		admin = new Pool({ connectionString: url.href, max: 1 });
		await admin.query('CREATE DATABASE "' + name + '"');
		created = true;
		url.pathname = "/" + name;
		db = new Pool({
			connectionString: url.href,
			options: "-c search_path=" + schemaName,
			max: 5,
		});
		await db.query('CREATE SCHEMA "' + schemaName + '"');
		for (const migration of [
			"001-initial-auth",
			"002-control-plane",
			"005-free-plugins",
			"030-auth-methods",
			"038-project-session-security",
		]) {
			await db.query(
				readFileSync(
					new URL("../../migrations/" + migration + ".sql", import.meta.url),
					"utf8",
				),
			);
		}
		await db.query(
			`INSERT INTO "user"(id,name,email,"emailVerified",username)
			VALUES ('owner','Alex',$1,true,'alex'),('other','Robin','robin@example.test',true,'robin')`,
			[email],
		);
		await db.query(
			`INSERT INTO "account"(id,"userId","accountId","providerId",password,"updatedAt")
			VALUES ('one','owner','owner','credential',$1,now()),('two','other','other','credential',$1,now())`,
			[await hash(password, 4)],
		);
	});
	afterAll(async () => {
		await db?.end();
		if (created) await dropClosedFixtureDatabase(admin, name);
		await admin?.end();
	});

	function project(accountSecurity?: AccountSecurity) {
		const engine = createOwnedProjectEngine({
			database: db,
			project: { slug, schemaName },
			baseURL: origin,
			basePath,
			signingSecret: secret,
			trustedOrigins: [],
			trustedIP: (request) => request.headers.get("x-real-ip"),
			policy: { ...defaultAuthPolicy, accountSecurity },
			emailAliases: { [alias]: "owner" },
			sdk: { personalApiKeys: true },
		});
		return (path: string, body?: object, cookie = "") =>
			engine.dispatch(
				new Request(origin + basePath + path, {
					method: body ? "POST" : "GET",
					headers: {
						origin,
						"content-type": "application/json",
						cookie,
						"x-real-ip": "192.0.2." + ++address,
					},
					body: body ? JSON.stringify(body) : undefined,
				}),
			);
	}

	it("counts concurrent wrong passwords together across IPs, alias and username without revealing lock state", async () => {
		const call = project({ passwordLockout: lockout });
		const failed = await Promise.all([
			call("/sign-in/email", { email, password: "wrong" }),
			call("/sign-in/username", { username: "alex", password: "wrong" }),
			call("/sign-in/email", { email: alias, password: "wrong" }),
		]);
		expect(failed.map((result) => result.status)).toEqual([401, 401, 401]);
		const blocked = await call("/sign-in/email", login);
		expect(blocked.status).toBe(401);
		expect(await blocked.json()).toEqual(await failed[0].json());
		expect(cookies(blocked)).toBe("");
		expect(
			(await call("/sign-in/email", { email: "robin@example.test", password }))
				.status,
		).toBe(200);
		const state = async () =>
			(
				await db.query(
					`SELECT key,count,"blockedUntil" FROM "allauthSecurityCounter" WHERE scope='fail-account'`,
				)
			).rows;
		const first = await state();
		expect(first).toEqual([
			{
				key: expect.stringMatching(/^fail-account:[0-9a-f]{64}$/),
				count: 3,
				blockedUntil: expect.any(Date),
			},
		]);
		await call("/sign-in/email", { email, password: "wrong" });
		expect(await state()).toEqual(first);
		await db.query(
			`UPDATE "allauthSecurityCounter" SET "blockedUntil"=now()-interval '1 second' WHERE scope='fail-account'`,
		);
		await call("/sign-in/email", { email, password: "wrong" });
		expect(await state()).toMatchObject([{ count: 1, blockedUntil: null }]);
		expect((await call("/sign-in/email", login)).status).toBe(200);
		expect(await state()).toEqual([]);
		const { rows } = await db.query(
			`SELECT type FROM "allauthEvent" WHERE type='security.account-locked'`,
		);
		expect(rows).toHaveLength(1);
	});

	it("requires another method without a valid device for the same account, while default sign-in is unchanged", async () => {
		const call = project({ verifyNewDevices: true });
		const denied = await call("/sign-in/email", login);
		expect(denied.status).toBe(403);
		expect(await denied.json()).toMatchObject({
			code: "NEW_DEVICE_VERIFICATION_REQUIRED",
		});
		expect(cookies(denied)).toBe("");
		const normal = await project()("/sign-in/email", login);
		const device = cookies(normal)
			.split("; ")
			.find((cookie) => cookie.includes(".control_device="));
		expect(device).toBeTruthy();
		expect((await call("/sign-in/email", login, device)).status).toBe(200);
		expect((await call("/sign-in/email", login, device + "x")).status).toBe(
			403,
		);
		expect(
			(
				await call(
					"/sign-in/email",
					{ email: "robin@example.test", password },
					device,
				)
			).status,
		).toBe(403);
	});

	it("extends activity independently of rolling renewal, caps refresh at absolute expiry and rejects expired sessions", async () => {
		const controls = { idleSeconds: 600, absoluteSeconds: 1800 };
		const call = project(controls);
		const signed = await call("/sign-in/email", login);
		const cookie = cookies(signed);
		const read = async () =>
			sessionDocument(
				await call("/get-session?disableRefresh=true", undefined, cookie),
			);
		const { session } = await read();
		expect(session).not.toHaveProperty("allauthRenewalExpiresAt");
		expect(session).not.toHaveProperty("allauthAbsoluteExpiresAt");
		const remaining = (expiresAt: string) => Date.parse(expiresAt) - Date.now();
		expect(remaining(session.expiresAt)).toBeGreaterThan(590000);
		expect(remaining(session.expiresAt)).toBeLessThanOrEqual(601000);
		const {
			rows: [row],
		} = await db.query(
			`UPDATE "session" SET "expiresAt"=now()+interval '5 seconds' WHERE id=$1 RETURNING token,"allauthRenewalExpiresAt"`,
			[session.id],
		);
		const active = await call(
			"/get-session?disableRefresh=true",
			undefined,
			cookie,
		);
		expect(cookies(active)).toBe("");
		expect(
			remaining((await sessionDocument(active)).session.expiresAt),
		).toBeGreaterThan(590000);
		await db.query(
			`UPDATE "session" SET "expiresAt"=now()+interval '10 seconds',"allauthRenewalExpiresAt"=now()+interval '20 seconds' WHERE id=$1`,
			[session.id],
		);
		expect(remaining((await read()).session.expiresAt)).toBeLessThanOrEqual(
			21000,
		);
		await db.query(
			`UPDATE "session" SET "allauthAbsoluteExpiresAt"=now()+interval '35 seconds' WHERE id=$1`,
			[session.id],
		);
		const refreshed = await call("/get-session", undefined, cookie);
		expect(cookies(refreshed)).toContain(".session_token=");
		const refreshedSession = (await sessionDocument(refreshed)).session;
		expect(remaining(refreshedSession.expiresAt)).toBeLessThanOrEqual(36000);
		expect(remaining(refreshedSession.expiresAt)).toBeGreaterThan(25000);
		await db.query(
			`UPDATE "session" SET "expiresAt"=now()-interval '1 second' WHERE id=$1`,
			[session.id],
		);
		const store = createProjectEngineStore(db, schemaName, controls);
		expect(await store.touch(row.token)).toBeNull();
		expect(await store.refresh(row.token, 604800, 86400)).toBeNull();
		expect(await read()).toBeNull();
	});

	/** @see ../../../../docs/content/docs/integrations/allauth-account-security.mdx */
	it("cannot renew a session which expires while an activity update waits for a row lock", async () => {
		const controls = { idleSeconds: 600 };
		const call = project(controls);
		const cookie = cookies(await call("/sign-in/email", login));
		const { session } = await sessionDocument(
			await call("/get-session", undefined, cookie),
		);
		const {
			rows: [{ token }],
		} = await db.query(
			`UPDATE "session" SET "expiresAt"=clock_timestamp()+interval '150 milliseconds', "allauthRenewalExpiresAt"=clock_timestamp()+interval '1 minute' WHERE id=$1 RETURNING token`,
			[session.id],
		);
		const store = createProjectEngineStore(db, schemaName, controls);
		const held = await db.connect();
		try {
			await held.query("BEGIN");
			await held.query('SELECT id FROM "session" WHERE id=$1 FOR UPDATE', [
				session.id,
			]);
			const waiting = store.touch(token);
			const renewal = store.refresh(token, 604800, 86400);
			await held.query("SELECT pg_sleep(0.25)");
			await held.query("COMMIT");
			expect(await Promise.all([waiting, renewal])).toEqual([null, null]);
		} finally {
			held.release(true);
		}
	});

	it("preserves original sign-in time across rotation and keeps stale reads separate from sensitive changes", async () => {
		const controls = { reverificationSeconds: 300, absoluteSeconds: 3600 };
		const call = project(controls);
		const cookie = cookies(await call("/sign-in/email", login));
		const { session } = await sessionDocument(
			await call("/get-session", undefined, cookie),
		);
		const {
			rows: [prior],
		} = await db.query(
			`UPDATE "session" SET "createdAt"=now()-interval '6 minutes' WHERE id=$1 RETURNING "createdAt"`,
			[session.id],
		);
		const stale = await call("/api-key/create", {}, cookie);
		expect(stale.status).toBe(403);
		expect(await stale.json()).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect((await call("/change-email", {}, cookie)).status).toBe(403);
		expect(
			(await sessionDocument(await call("/get-session", undefined, cookie)))
				.session.id,
		).toBe(session.id);
		const store = createProjectEngineStore(db, schemaName, controls);
		const rotated = await store.transaction((client) =>
			store.createSession(client, {
				id: randomUUID(),
				userId: "owner",
				token: randomUUID(),
				expiresIn: 604800,
				ip: "",
				userAgent: "",
				priorSignIn: prior.createdAt.toISOString(),
			}),
		);
		expect(Date.parse(rotated.createdAt)).toBe(prior.createdAt.getTime());
		expect(Date.parse(rotated.expiresAt) - Date.parse(rotated.createdAt)).toBe(
			3600000,
		);
	});
});
