import { createHmac, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { createProjectEmailSignInStore } from "./owned-project-email-sign-in-store";
import { createOwnedProjectEngine } from "./owned-project-engine";
import type { ProfileMail } from "./profile-emails";

const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const project = {
	slug: "verified-contacts",
	schemaName: "allauth_project_" + randomUUID().replaceAll("-", ""),
	id: randomUUID(),
	workspaceId: randomUUID(),
};
const secret = "fixture-only-" + randomUUID();
const origin = "https://accounts.example";
const primary = "original@example.com";
const other = "additional@example.com";
const policy = {
	...defaultAuthPolicy,
	accountSecurity: { profileEmails: true },
	registration: {
		mode: "open" as const,
		allow: ["example.com"],
		deny: ["blocked@example.com"],
		blockAliases: true,
		blockDisposable: true,
	},
};
const mail: ProfileMail[] = [];
const schema = `"${project.schemaName}"`;
const token = randomUUID();
const secondToken = randomUUID();

describe.skipIf(!existsSync(marker))("verified profile email addresses", () => {
	const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
	let admin: Pool;
	let database: Pool;
	let engine: ReturnType<typeof createOwnedProjectEngine>;
	let ip = 1;
	const userSql = `INSERT INTO ${schema}."user" (id,name,email,"emailVerified",role,banned,"twoFactorEnabled","isAnonymous")
		VALUES ($1,'Fixture user',$2,true,'user',false,false,false)`;
	const call = (
		action: "list" | "request" | "verify",
		body?: object,
		cookie: string = token,
		headers: Record<string, string> = {},
	) => {
		const value =
			cookie +
			"." +
			createHmac("sha256", secret).update(cookie).digest("base64");
		return engine.dispatch(
			new Request(
				origin +
					"/api/auth/profile/emails" +
					(action === "list" ? "" : "/" + action),
				{
					method: action === "list" ? "GET" : "POST",
					headers: {
						origin,
						"content-type": "application/json",
						cookie:
							"__Secure-allauth_project_verified-contacts.session_token=" +
							encodeURIComponent(value),
						...headers,
					},
					body: body ? JSON.stringify(body) : undefined,
				},
			),
		);
	};
	const request = async (body: object) => {
		const response = await call("request", body);
		expect(response.status).toBe(200);
		return (await response.json()) as { requestId: string };
	};
	const add = async (email = other) => {
		const challenge = await request({ action: "add", email });
		const response = await call("verify", {
			...challenge,
			code: mail.at(-1)?.code,
		});
		expect(response.status).toBe(200);
		const profile = (await response.json()) as {
			addresses: { id: string; email: string }[];
		};
		return profile.addresses.find((item) => item.email === email)!.id;
	};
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
		const client = await database.connect();
		try {
			const migrate = (file: string) =>
				client.query(
					readFileSync(
						new URL(`../../migrations/${file}.sql`, import.meta.url),
						"utf8",
					),
				);
			await migrate("007-auth-configuration");
			await migrate("029-managed-services");
			await client.query("CREATE SCHEMA " + schema);
			await client.query("SET search_path TO " + schema);
			for (const file of [
				"001-initial-auth",
				"002-control-plane",
				"005-free-plugins",
				"006-analytics",
				"026-managed-organizations",
				"030-auth-methods",
				"033-registration",
				"038-project-session-security",
			])
				await migrate(file);
			await client.query(userSql, ["legacy", "Legacy@Example.com"]);
			await client.query(userSql, ["variant", "legacy@example.com"]);
			await migrate("042-profile-emails");
			expect(
				(await client.query('SELECT "primaryCount" FROM "allauthProfileEmail"'))
					.rows,
			).toEqual([{ primaryCount: 2 }]);
			await client.query('DELETE FROM "user"');
			expect(
				(await client.query('SELECT 1 FROM "allauthProfileEmail"')).rowCount,
			).toBe(0);
			await client.query("RESET search_path");
			await client.query(
				'INSERT INTO public."allauthAuthConfiguration" (id,policy,version,"updatedBy") VALUES ($1,$2,1,\'actor\')',
				[project.id, JSON.stringify(policy)],
			);
		} finally {
			client.release();
		}
		engine = createOwnedProjectEngine({
			database,
			project,
			policy,
			baseURL: origin,
			basePath: "/api/auth",
			signingSecret: secret,
			trustedIP: () => "192.0.2." + ip,
			trustedOrigins: [],
			emailAliases: { "alias@example.com": "fixture" },
			signUp: {
				admit: async () => ({ allowed: true, retryAfter: 0 }),
				checkPasswordSafety: async () => "allowed",
				verification: {
					callbackURLs: [origin + "/account"],
					defer: (job) => void job(),
					send: async (user) => {
						mail.push({ to: user.email, purpose: "confirm", code: "" });
					},
				},
			},
			managedServices: {
				env: {},
				scope: { realmId: project.id, workspaceId: project.workspaceId },
			},
			profileMail: (value) => mail.push(value),
		});
	});
	beforeEach(async () => {
		ip++;
		mail.length = 0;
		await database.query(
			`DELETE FROM ${schema}."user"; DELETE FROM ${schema}."rateLimit"; DELETE FROM ${schema}.verification; DELETE FROM ${schema}."allauthAnalyticsEntity"`,
		);
		await database.query(
			'UPDATE public."allauthAuthConfiguration" SET policy=$1,version=version+1',
			[JSON.stringify(policy)],
		);
		await database.query(userSql, ["fixture", primary]);
		await database.query(`INSERT INTO ${schema}.account (id,"accountId","userId","providerId",password,"updatedAt")
			VALUES ('local','fixture','fixture','credential','synthetic',now())`);
		for (const value of [token, secondToken])
			await database.query(
				`INSERT INTO ${schema}.session (id,"userId",token,"expiresAt","updatedAt")
			VALUES ($1,'fixture',$2,now()+interval '1 hour',now())`,
				[randomUUID(), value],
			);
	});
	afterAll(async () => {
		await database?.end();
		if (admin) {
			try {
				await dropClosedFixtureDatabase(admin, name);
			} finally {
				await admin.end();
			}
		}
	});

	/** @see ../../../../docs/content/docs/integrations/allauth-profile-emails.mdx */
	it("keeps secondary reservations indistinguishable from primary duplicates at password sign-up", async () => {
		await add();
		mail.length = 0;
		for (const email of [primary, other, "alias@example.com"]) {
			const response = await engine.dispatch(
				new Request(origin + "/api/auth/sign-up/email", {
					method: "POST",
					headers: { origin, "content-type": "application/json" },
					body: JSON.stringify({
						name: "New",
						email,
						password: "Fixture#2026!",
					}),
				}),
			);
			expect(response.status).toBe(200);
			expect(response.headers.get("set-cookie")).toBeNull();
			expect(await response.json()).toMatchObject({
				token: null,
				user: { email, emailVerified: false, name: "New" },
			});
		}
		expect(mail).toHaveLength(0);
		expect(
			(await database.query(`SELECT email FROM ${schema}."user"`)).rows,
		).toEqual([{ email: primary }]);
	});

	/** @see ../../../../docs/content/docs/integrations/allauth-profile-emails.mdx */
	it("keeps verified secondaries out of email sign-in after profile management is disabled", async () => {
		await add();
		const signin = createProjectEmailSignInStore({
			database,
			schemaName: project.schemaName,
			policy: defaultAuthPolicy,
			completeSignIn: async () => {
				throw new Error("Secondary must never authenticate.");
			},
		});
		expect(
			await signin.issueOtp({ email: other }, new Request(origin)),
		).toBeNull();
		expect(
			await signin.issueMagic({ email: other }, new Request(origin)),
		).toBeNull();
		expect(
			await signin.issueOtp({ email: primary }, new Request(origin)),
		).toMatch(/^\d{6}$/);
	});

	it("requires a fresh ordinary session, verifies once in that session and blocks other primary writers", async () => {
		expect((await call("list", undefined, "bad")).status).toBe(403);
		expect(
			(
				await call("list", undefined, token, {
					authorization: "Bearer blocked",
				})
			).status,
		).toBe(403);
		expect(
			(
				await call("request", { action: "add", email: other }, token, {
					origin: "https://elsewhere.example",
				})
			).status,
		).toBe(403);
		const challenge = await request({
			action: "add",
			email: other.toUpperCase(),
		});
		expect(mail).toMatchObject([{ to: other, purpose: "add" }]);
		const proof = { ...challenge, code: mail[0].code };
		const pending = await database.query(
			`SELECT proof FROM ${schema}."allauthProfileEmailChallenge"`,
		);
		expect(pending.rows[0].proof).toMatch(/^[a-f0-9]{64}$/);
		expect((await call("verify", proof, secondToken)).status).toBe(400);
		const result = await call("verify", proof);
		expect(result.headers.get("cache-control")).toBe("no-store");
		expect(await result.json()).toMatchObject({
			primary,
			canPromote: true,
			addresses: [{ email: other }],
		});
		expect((await call("verify", proof)).status).toBe(400);
		await expect(
			database.query(userSql, ["foreign", other.toUpperCase()]),
		).rejects.toMatchObject({ code: "23505", constraint: "user_email_key" });
		await database.query(userSql, ["foreign", "third@example.com"]);
		await expect(
			database.query(
				`UPDATE ${schema}."user" SET email=$1 WHERE id='foreign'`,
				[other],
			),
		).rejects.toMatchObject({ code: "23505" });
		const signin = createProjectEmailSignInStore({
			database,
			schemaName: project.schemaName,
			policy,
			completeSignIn: async () => {
				throw new Error("Secondary must never authenticate.");
			},
		});
		expect(
			await signin.issueOtp({ email: other }, new Request(origin)),
		).toBeNull();
		expect(
			await signin.issueMagic({ email: other }, new Request(origin)),
		).toBeNull();
		await database.query(
			`UPDATE ${schema}.session SET "createdAt"=now()-interval '16 minutes'`,
		);
		expect(
			(await call("request", { action: "add", email: "new@example.com" }))
				.status,
		).toBe(403);
		await database.query(`DELETE FROM ${schema}."user" WHERE id='fixture'`);
		await database.query(userSql, ["reclaimed", other]);
	});

	it("requires both independent proofs, overwrites no identity and retires old sign-in and recovery proofs", async () => {
		const id = await add();
		const challenge = await request({ action: "promote", id });
		expect(mail.slice(1)).toMatchObject([
			{ to: other, purpose: "promote" },
			{ to: primary, purpose: "confirm" },
		]);
		const proof = {
			...challenge,
			code: mail[1].code,
			primaryCode: mail[2].code,
		};
		expect(
			(await call("verify", { ...challenge, code: proof.code })).status,
		).toBe(400);
		await database.query(
			`INSERT INTO ${schema}.verification(id,identifier,value,"expiresAt") VALUES
			('r','reset-password:test','fixture',now()+interval '1 hour'),
			('m','magic-link:test',$1,now()+interval '5 minutes'),
			('o',$2,'fixture-proof',now()+interval '5 minutes')`,
			[
				JSON.stringify({ type: "magic-link", email: other }),
				"sign-in-otp-" + primary,
			],
		);
		const result = await call("verify", proof);
		expect(result.status).toBe(200);
		const profile = (await result.json()) as { addresses: { id: string }[] };
		expect(profile).toMatchObject({
			primary: other,
			addresses: [{ email: primary }],
		});
		expect(
			(
				await database.query(
					`SELECT email,"emailVerified" FROM ${schema}."user" WHERE id='fixture'`,
				)
			).rows,
		).toEqual([{ email: other, emailVerified: true }]);
		expect(
			(
				await database.query(
					`SELECT 1 FROM ${schema}.verification WHERE id IN ('r','m','o')`,
				)
			).rowCount,
		).toBe(0);
		expect((await call("verify", proof)).status).toBe(400);
		expect((await call("request", { action: "remove", id })).status).toBe(409);
		const remove = await request({
			action: "remove",
			id: profile.addresses[0].id,
		});
		expect(mail.at(-1)).toMatchObject({ to: other, purpose: "remove" });
		expect(
			await (
				await call("verify", { ...remove, code: mail.at(-1)?.code })
			).json(),
		).toEqual({ primary: other, addresses: [], canPromote: true });
		await database.query(userSql, ["new-owner", primary]);
	});

	it("hides collisions, reserved migration aliases and unapproved addresses, and leaves pending addresses free", async () => {
		for (const email of [
			primary,
			"alias@example.com",
			"blocked@example.com",
			"name+alias@example.com",
			"other@elsewhere.example",
		])
			await request({ action: "add", email });
		expect(mail).toHaveLength(0);
		const challenge = await request({ action: "add", email: other });
		await database.query(userSql, ["concurrent", other]);
		expect(
			(await call("verify", { ...challenge, code: mail[0].code })).status,
		).toBe(409);
		expect(await (await call("list")).json()).toMatchObject({ addresses: [] });
	});

	it("serializes an address claim racing a primary writer and limits a profile to four secondary addresses", async () => {
		for (const email of [
			"one@example.com",
			"two@example.com",
			"three@example.com",
		])
			await add(email);
		const challenge = await request({ action: "add", email: other });
		const [owner, created] = await Promise.all([
			call("verify", { ...challenge, code: mail.at(-1)?.code }),
			database.query(userSql, ["race", other]).then(
				() => true,
				(error: unknown) => {
					expect(error).toMatchObject({
						code: "23505",
						constraint: "user_email_key",
					});
					return false;
				},
			),
		]);
		expect(owner.status).toBe(created ? 409 : 200);
		if (created) await add("four@example.com");
		expect(
			(await call("request", { action: "add", email: "five@example.com" }))
				.status,
		).toBe(409);
	});

	it("expires codes, enforces the attempt budget and rechecks live policy and session state", async () => {
		const first = await request({ action: "add", email: other });
		const wrong = mail[0].code === "000000" ? "111111" : "000000";
		for (let i = 0; i < 5; i++)
			expect((await call("verify", { ...first, code: wrong })).status).toBe(
				400,
			);
		expect(
			(await call("verify", { ...first, code: mail[0].code })).status,
		).toBe(400);
		const second = await request({ action: "add", email: other });
		await database.query(
			`UPDATE ${schema}."allauthProfileEmailChallenge" SET "expiresAt"=now()-interval '1 second'`,
		);
		expect(
			(await call("verify", { ...second, code: mail[1].code })).status,
		).toBe(400);
		const next = await request({ action: "add", email: other });
		await database.query(
			'UPDATE public."allauthAuthConfiguration" SET policy=$1,version=version+1',
			[JSON.stringify(defaultAuthPolicy)],
		);
		expect((await call("verify", { ...next, code: mail[2].code })).status).toBe(
			403,
		);
		await database.query(
			'UPDATE public."allauthAuthConfiguration" SET policy=$1,version=version+1',
			[JSON.stringify(policy)],
		);
		expect((await call("verify", { ...next, code: mail[2].code })).status).toBe(
			400,
		);
		await database.query(
			`UPDATE ${schema}.session SET "impersonatedBy"='staff'`,
		);
		expect((await call("list")).status).toBe(403);
	});

	it("checks live network rules before promotion without locking the user out of removal", async () => {
		const id = await add();
		await database.query(
			'UPDATE public."allauthAuthConfiguration" SET policy=$1,version=version+1',
			[
				JSON.stringify({
					...policy,
					registration: {
						...policy.registration,
						blockedNetworks: ["192.0.2.0/24"],
					},
				}),
			],
		);
		expect(await (await call("list")).json()).toMatchObject({
			canPromote: false,
			primary,
		});
		expect((await call("request", { action: "promote", id })).status).toBe(409);
		expect((await call("request", { action: "remove", id })).status).toBe(200);
	});
	it("rejects a provider linked during promotion and disallows directory-managed profiles", async () => {
		const id = await add();
		const next = await request({ action: "promote", id });
		await database.query(
			`INSERT INTO ${schema}.account(id,"userId","providerId","accountId","updatedAt") VALUES ('external','fixture','google','subject',now())`,
		);
		expect(
			(
				await call("verify", {
					...next,
					code: mail[1].code,
					primaryCode: mail[2].code,
				})
			).status,
		).toBe(409);
		expect(await (await call("list")).json()).toMatchObject({
			primary,
			canPromote: false,
		});
		await database.query(`UPDATE ${schema}."user" SET "directoryManaged"=true`);
		expect((await call("list")).status).toBe(403);
	});
});
