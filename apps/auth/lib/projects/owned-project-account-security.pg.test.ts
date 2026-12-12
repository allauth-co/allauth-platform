import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { hash } from "bcryptjs";
import { getTestInstance } from "better-auth/test";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { AccountSecurity, AuthPolicy } from "../auth-policy/policy";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { productionTwoFactor } from "../mfa";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { projectPostgresFixture } from "../testing/project-postgres-fixture";
import { openLegacyMfaRecord, sealLegacyMfaRecord } from "./legacy-mfa-record";
import {
	createOwnedProjectEmailOtpProof,
	projectEmailOtpIdentifier,
} from "./owned-project-email-otp-proof";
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
async function deviceDocument(response: Response) {
	return (await response.json()) as {
		devices: { id: string; kind: "recognized" | "mfa"; current: boolean }[];
	};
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
			"040-session-tasks",
			"049-authentication-attempts",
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

	function project(
		accountSecurity?: AccountSecurity,
		sessionTasks?: AuthPolicy["sessionTasks"],
		extra?: Partial<Parameters<typeof createOwnedProjectEngine>[0]>,
	) {
		const engine = createOwnedProjectEngine({
			database: db,
			project: { slug, schemaName },
			baseURL: origin,
			basePath,
			signingSecret: secret,
			trustedOrigins: [],
			trustedIP: (request) => request.headers.get("x-real-ip"),
			policy: { ...defaultAuthPolicy, accountSecurity, sessionTasks },
			emailAliases: { [alias]: "owner" },
			sdk: { personalApiKeys: true },
			...extra,
		});
		return (
			path: string,
			body?: object,
			cookie = "",
			headers: Record<string, string> = {},
		) =>
			engine.dispatch(
				new Request(origin + basePath + path, {
					method: body ? "POST" : "GET",
					headers: {
						origin,
						"content-type": "application/json",
						cookie,
						"x-real-ip": "192.0.2." + ++address,
						...headers,
					},
					body: body ? JSON.stringify(body) : undefined,
				}),
			);
	}

	async function setupMember() {
		const id = randomUUID();
		const email = id + "@example.test";
		await db.query(
			`INSERT INTO "user"(id,name,email,"emailVerified") VALUES ($1,'Member',$2,true)`,
			[id, email],
		);
		await db.query(
			`INSERT INTO "account"(id,"userId","accountId","providerId",password,"updatedAt") VALUES ($1,$1,$1,'credential',$2,now())`,
			[id, await hash(password, 4)],
		);
		await db.query(
			`INSERT INTO "organization"(id,name,slug,"createdAt") VALUES ($1,'Example',$1,now())`,
			[id],
		);
		await db.query(
			`INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ($1,$1,$1,'member',now())`,
			[id],
		);
		return { id, credentials: { email, password } };
	}

	it("withholds a session until a live membership and authenticator enrollment both complete", async () => {
		const { id, credentials } = await setupMember();
		const call = project(undefined, {
			selectOrganization: true,
			requireMfaEnrollment: true,
		});
		const signed = await call("/sign-in/email", credentials);
		expect(await signed.json()).toEqual({
			sessionTaskRedirect: true,
			task: "select-organization",
		});
		const pending = cookies(signed);
		expect(pending).toContain(".session_task=");
		expect(pending).not.toContain(".session_token=");
		expect(
			await (await call("/get-session", undefined, pending)).json(),
		).toBeNull();
		expect((await call("/sdk/sessions", undefined, pending)).status).toBe(401);
		const action = (op: string, input: object = {}) =>
			call("/session-tasks/" + op, input, pending);
		expect(
			(
				await call("/session-tasks/status", {}, pending, {
					origin: "https://untrusted.example",
				})
			).status,
		).toBe(403);
		expect(
			(
				await call("/session-tasks/status", {}, pending, {
					authorization: "Bearer test",
				})
			).status,
		).toBe(403);
		expect(
			(await call("/session-tasks/status", {}, pending + "x")).status,
		).toBe(401);
		expect(await (await action("status")).json()).toMatchObject({
			organizations: [{ id, name: "Example" }],
		});
		expect((await action("start-mfa", { password })).status).toBe(400);
		expect(
			(await action("select-organization", { organizationId: "other" })).status,
		).toBe(403);
		expect(
			await (
				await action("select-organization", { organizationId: id })
			).json(),
		).toMatchObject({ task: "enroll-mfa", passwordRequired: true });
		expect((await action("start-mfa", { password: "incorrect" })).status).toBe(
			400,
		);
		const setup = await action("start-mfa", { password });
		expect(await setup.json()).toMatchObject({
			method: "totp",
			totpURI: expect.stringContaining("otpauth://totp/"),
			backupCodes: expect.any(Array),
		});
		const stored = (
			await db.query('SELECT secret FROM "twoFactor" WHERE "userId"=$1', [id])
		).rows[0];
		const key = openLegacyMfaRecord(stored.secret, { secret });
		const native = await getTestInstance(
			{ plugins: [productionTwoFactor(origin)], logger: { disabled: true } },
			{ disableTestUser: true },
		);
		const code = (await native.auth.api.generateTOTP({ body: { secret: key } }))
			.code;
		await db.query('DELETE FROM "member" WHERE id=$1', [id]);
		expect((await action("verify-mfa", { code })).status).toBe(403);
		await db.query(
			`INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ($1,$1,$1,'member',now())`,
			[id],
		);
		const results = await Promise.all([
			action("verify-mfa", { code }),
			action("verify-mfa", { code }),
		]);
		expect(results.map((result) => result.status).sort()).toEqual([200, 401]);
		const active = cookies(results.find((result) => result.ok)!);
		expect(active).toContain(".session_token=");
		expect(
			await (await call("/get-session", undefined, active)).json(),
		).toMatchObject({
			session: { activeOrganizationId: id },
			user: { id, twoFactorEnabled: true },
		});
		expect((await action("status")).status).toBe(401);
		expect(
			(await call("/two-factor/disable", { password }, active)).status,
		).toBe(403);
		const again = await call("/sign-in/email", credentials);
		expect(await again.json()).toMatchObject({ twoFactorRedirect: true });
		const retry = await call(
			"/two-factor/verify-totp",
			{ code: "invalid" },
			cookies(again),
		);
		expect(retry.status).toBe(401);
		expect(await retry.json()).not.toHaveProperty("attemptId");
		const proved = await call(
			"/two-factor/verify-totp",
			{ code },
			cookies(again),
		);
		expect(await proved.json()).toMatchObject({ task: "select-organization" });
		expect(cookies(proved)).not.toContain(".session_token=");
		const completed = await call(
			"/session-tasks/select-organization",
			{ organizationId: id },
			cookies(proved),
		);
		expect(completed.status).toBe(200);
		const attempts = await db.query(
			`SELECT "authAttemptId",array_agg(type ORDER BY "createdAt") AS types
			FROM "allauthEvent" WHERE "authAttemptId" IN (
				SELECT "authAttemptId" FROM "allauthEvent" WHERE type='auth.sign-in' AND "userId"=$1
			) AND type IN ('auth.mfa-required','auth.session-task-required','auth.session-task-completed','auth.sign-in')
			GROUP BY "authAttemptId" ORDER BY min("createdAt")`,
			[id],
		);
		expect(attempts.rows.map((row) => row.types)).toEqual([
			[
				"auth.session-task-required",
				"auth.sign-in",
				"auth.session-task-completed",
			],
			[
				"auth.mfa-required",
				"auth.sign-in",
				"auth.session-task-required",
				"auth.sign-in",
				"auth.session-task-completed",
			],
		]);
		for (const row of attempts.rows) {
			expect(
				cookies(again) + cookies(proved) + cookies(completed),
			).not.toContain(row.authAttemptId);
		}
	});

	it("binds fresh proof to the browser, account, realm, origin and session without resetting session age", async () => {
		const { id, credentials } = await setupMember();
		const other = "https://trusted.example";
		const call = project(
			{ reverificationSeconds: 300, absoluteSeconds: 3600 },
			undefined,
			{ trustedOrigins: [other] },
		);
		const first = cookies(await call("/sign-in/email", credentials));
		const second = cookies(await call("/sign-in/email", credentials));
		await db.query(
			'UPDATE "session" SET "createdAt"=now()-interval \'6 minutes\' WHERE "userId"=$1',
			[id],
		);
		const sessions = async () =>
			(
				await db.query(
					'SELECT id,"createdAt","expiresAt","allauthAbsoluteExpiresAt" FROM "session" WHERE "userId"=$1 ORDER BY id',
					[id],
				)
			).rows;
		const original = await sessions();
		const devices = async (cookie: string) =>
			(await call("/session/devices", {}, cookie)).json();
		expect(await devices(first)).toMatchObject({
			hasMore: false,
			reverification: { method: "password", fresh: false, seconds: 300 },
		});
		const denied = await call("/session/forget-device", { all: true }, first);
		expect(await denied.json()).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(
			(
				await call("/session/reverify", { password }, first, {
					origin: "https://bad.example",
				})
			).status,
		).toBe(403);
		expect(
			(
				await call("/session/reverify", { password }, first, {
					authorization: "Bearer fixture",
				})
			).status,
		).toBe(403);
		expect((await call("/session/reverify", { password })).status).toBe(401);
		expect(
			(await call("/session/reverify", { password: "invalid" }, first)).status,
		).toBe(403);
		const verified = await call("/session/reverify", { password }, first);
		expect(await verified.json()).toMatchObject({
			verified: true,
			expiresAt: expect.any(String),
		});
		expect(verified.headers.get("set-cookie")).toContain("HttpOnly");
		const proof = cookies(verified);
		expect(proof).toContain(".reverified=");
		expect(proof).not.toContain(".session_token=");
		const current = first + "; " + proof;
		expect(await devices(current)).toMatchObject({
			reverification: { fresh: true },
		});
		const deniedChange = async (cookie: string, source = origin) =>
			(await call("/api-key/create", {}, cookie, { origin: source })).json();
		expect(await deniedChange(first)).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(await deniedChange(current)).not.toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(await deniedChange(current + "x")).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(await deniedChange(current, other)).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(await deniedChange(second + "; " + proof)).toMatchObject({
			code: "REVERIFICATION_REQUIRED",
		});
		expect(await sessions()).toEqual(original);
		const afterExpiry = Date.now() + 301000;
		const clock = vi.spyOn(Date, "now").mockReturnValue(afterExpiry);
		try {
			expect(await deniedChange(current)).toMatchObject({
				code: "REVERIFICATION_REQUIRED",
			});
		} finally {
			clock.mockRestore();
		}
		await db.query(
			'UPDATE "session" SET "impersonatedBy"=\'support\' WHERE "userId"=$1',
			[id],
		);
		expect((await call("/session/devices", {}, current)).status).toBe(401);
		expect(
			(await call("/session/reverify", { password }, current)).status,
		).toBe(401);
	});

	it("shares account lockout between password verification and sign-in, and requires managed accounts to sign in again", async () => {
		const { id, credentials } = await setupMember();
		const call = project({ passwordLockout: lockout });
		const active = cookies(await call("/sign-in/email", credentials));
		for (let index = 0; index < 3; index++) {
			expect(
				(await call("/session/reverify", { password: "wrong" }, active)).status,
			).toBe(403);
		}
		expect((await call("/session/reverify", { password }, active)).status).toBe(
			403,
		);
		expect((await call("/sign-in/email", credentials)).status).toBe(401);
		expect(
			(
				await db.query(
					`SELECT type FROM "allauthEvent" WHERE type='security.account-locked' AND "userId"=$1`,
					[id],
				)
			).rowCount,
		).toBe(1);
		await db.query(
			`UPDATE "allauthSecurityCounter" SET "blockedUntil"=now()-interval '1 second' WHERE scope='fail-account'`,
		);
		expect((await call("/session/reverify", { password }, active)).status).toBe(
			200,
		);
		await db.query('UPDATE "user" SET "directoryManaged"=true WHERE id=$1', [
			id,
		]);
		expect(
			await (await call("/session/reverify", { password }, active)).json(),
		).toMatchObject({ code: "SIGN_IN_REQUIRED" });
	});

	it("requires fresh MFA even on a remembered browser and revokes trust without ending sessions", async () => {
		const { id, credentials } = await setupMember();
		const call = project({ reverificationSeconds: 60 });
		const key = "disposable-totp-session-security";
		await db.query('UPDATE "user" SET "twoFactorEnabled"=true WHERE id=$1', [
			id,
		]);
		await db.query(
			'INSERT INTO "twoFactor"(id,"userId",secret,"backupCodes",verified) VALUES ($1,$1,$2,$3,true)',
			[
				id,
				sealLegacyMfaRecord(key, { secret }),
				sealLegacyMfaRecord('["abcde-fghij"]', { secret }),
			],
		);
		const native = await getTestInstance(
			{ plugins: [productionTwoFactor(origin)], logger: { disabled: true } },
			{ disableTestUser: true },
		);
		const pending = cookies(await call("/sign-in/email", credentials));
		const active = cookies(
			await call(
				"/two-factor/verify-backup-code",
				{ code: "abcde-fghij", trustDevice: true },
				pending,
			),
		);
		expect(active).toContain(".trust_device=");
		await db.query(
			'UPDATE "session" SET "createdAt"=now()-interval \'2 minutes\' WHERE "userId"=$1',
			[id],
		);
		const listing = await deviceDocument(
			await call("/session/devices", {}, active),
		);
		expect(listing).toMatchObject({
			reverification: { method: "password-totp", fresh: false },
		});
		expect(listing.devices).toEqual(
			expect.arrayContaining([
				expect.objectContaining({ kind: "mfa", current: true }),
				expect.objectContaining({ kind: "recognized", current: true }),
			]),
		);
		expect(JSON.stringify(listing)).not.toMatch(
			/deviceHash|identifier|trust-device-|secret|token/,
		);
		const verify = (code?: string) =>
			call("/session/reverify", { password, code }, active);
		expect((await verify()).status).toBe(403);
		const code = (await native.auth.api.generateTOTP({ body: { secret: key } }))
			.code;
		const attempts = await Promise.all([verify(code), verify(code)]);
		expect(attempts.map((attempt) => attempt.status).sort()).toEqual([
			200, 403,
		]);
		const browser =
			active + "; " + cookies(attempts.find((attempt) => attempt.ok)!);
		const trust = listing.devices.find((device) => device.kind === "mfa")!;
		const revoke = await call(
			"/session/forget-device",
			{ id: trust.id, kind: "mfa" },
			browser,
		);
		expect(await revoke.json()).toEqual({ forgotten: 1 });
		expect(revoke.headers.get("set-cookie")).toContain(".trust_device=;");
		expect(
			(await deviceDocument(await call("/session/devices", {}, browser)))
				.devices,
		).toHaveLength(1);
		expect(
			await (await call("/get-session", undefined, active)).json(),
		).toMatchObject({ user: { id } });
		expect(
			await (await call("/sign-in/email", credentials, active)).json(),
		).toMatchObject({ twoFactorRedirect: true });
	});

	it("scopes recognition and deletion to the account and preserves a required sign-in for non-password accounts", async () => {
		const { id, credentials } = await setupMember();
		const call = project();
		const first = cookies(await call("/sign-in/email", credentials));
		const second = cookies(await call("/sign-in/email", credentials));
		const foreign = cookies(await call("/sign-in/email", login));
		const pages = async (cookie: string) =>
			(await deviceDocument(await call("/session/devices", {}, cookie)))
				.devices;
		const initial = await pages(first);
		expect(initial).toHaveLength(2);
		expect(initial[0]!.current).toBe(true);
		const target = { id: initial[0]!.id, kind: "recognized" };
		expect(
			await (await call("/session/forget-device", target, foreign)).json(),
		).toEqual({ forgotten: 0 });
		expect(await pages(first)).toEqual(initial);
		expect(
			await (await call("/session/forget-device", target, second)).json(),
		).toEqual({ forgotten: 1 });
		const protectedCall = project({ verifyNewDevices: true });
		expect(
			await (await protectedCall("/sign-in/email", credentials, first)).json(),
		).toMatchObject({ code: "NEW_DEVICE_VERIFICATION_REQUIRED" });
		expect(
			await (
				await call("/session/forget-device", { all: true }, second)
			).json(),
		).toEqual({ forgotten: 1 });
		expect(await pages(second)).toHaveLength(0);
		expect((await pages(foreign)).length).toBeGreaterThan(0);
		await db.query('DELETE FROM "account" WHERE "userId"=$1', [id]);
		expect(
			await (await call("/session/devices", {}, first)).json(),
		).toMatchObject({ reverification: { method: "sign-in" } });
		expect(
			await (await call("/session/reverify", { password }, first)).json(),
		).toMatchObject({ code: "SIGN_IN_REQUIRED" });
	});

	/** @see ../../../../docs/content/docs/integrations/allauth-account-security.mdx */
	it("does not restore a forgotten browser cookie when its owner next signs in", async () => {
		const { credentials } = await setupMember();
		const call = project();
		const first = cookies(await call("/sign-in/email", credentials));
		const recognized = first
			.split("; ")
			.find((cookie) => cookie.includes(".control_device="))!;
		await call("/session/forget-device", { all: true }, first);
		const second = cookies(
			await call("/sign-in/email", credentials, recognized),
		);
		expect(second).toContain(".control_device=");
		expect(second).not.toContain(recognized);
		const strict = project({ verifyNewDevices: true });
		expect(
			(await strict("/sign-in/email", credentials, recognized)).status,
		).toBe(403);
		expect((await strict("/sign-in/email", credentials, second)).status).toBe(
			200,
		);
	});

	it("cancels, replaces, expires and invalidates pending member proofs", async () => {
		const { id, credentials } = await setupMember();
		const call = project(undefined, { selectOrganization: true });
		const signIn = async () =>
			cookies(await call("/sign-in/email", credentials));
		const choose = (token: string) =>
			call("/session-tasks/select-organization", { organizationId: id }, token);
		const previous = await signIn();
		const current = await signIn();
		expect((await choose(previous)).status).toBe(401);
		expect((await call("/session-tasks/cancel", {}, current)).status).toBe(200);
		expect((await choose(current)).status).toBe(401);
		const stale = await signIn();
		await db.query(
			`UPDATE "allauthSessionTask" SET "expiresAt"=now()-interval '1 second' WHERE "userId"=$1`,
			[id],
		);
		expect((await choose(stale)).status).toBe(401);
		const revoked = await signIn();
		await db.query('UPDATE "user" SET banned=true WHERE id=$1', [id]);
		await db.query('UPDATE "user" SET banned=false WHERE id=$1', [id]);
		expect((await choose(revoked)).status).toBe(401);
		const verified = await choose(await signIn());
		expect(await verified.json()).toMatchObject({
			session: { activeOrganizationId: id },
		});
		expect((await call("/sign-in/email", login)).status).toBe(200);
	});

	/** @see ../../../../docs/content/docs/integrations/allauth-session-tasks.mdx */
	it("requires verified workspace authority and configured recovery, revokes access, and clears the requirement on password reset", async () => {
		const { id, credentials } = await setupMember();
		await db.query(`CREATE TABLE public."user" (id text,role text,"emailVerified" boolean,banned boolean,"directoryDisabled" boolean,"isAnonymous" boolean);
		CREATE TABLE public."session"(id text,"userId" text,"expiresAt" timestamptz,"impersonatedBy" text);
		CREATE TABLE public."allauthWorkspace"(id text,protected boolean);
		CREATE TABLE public."allauthProject"(id text,slug text,"schemaName" text,"workspaceId" text);
		INSERT INTO public."user" VALUES ('admin','admin',true,false,false,false);
		INSERT INTO public."session" VALUES ('browser','admin',now()+interval '1 hour',null);
		INSERT INTO public."allauthWorkspace" VALUES ('space',false)`);
		await db.query(
			`INSERT INTO public."allauthProject" VALUES ('project',$1,$2,'space')`,
			[slug, schemaName],
		);
		const adminDeletion = {
			id: "project",
			workspaceId: "space",
			platformOrigin: origin,
			readWorkspacePrincipal: async (headers: Headers) =>
				headers.get("cookie") === "console=ok"
					? {
							user: {
								id: "admin",
								name: "Admin",
								email: "admin@example.test",
								emailVerified: true,
								role: "admin",
							},
							session: { id: "browser", userId: "admin" },
						}
					: null,
		};
		const recovery: NonNullable<
			Parameters<typeof createOwnedProjectEngine>[0]["recovery"]
		> = {
			publicLinkBaseURL: origin + basePath,
			resetCallbackURLs: [origin + "/reset-password"],
			verificationCallbackURLs: [origin + "/account"],
			email: {
				environment: {
					EMAIL_FROM: "security@example.test",
					EMAIL_PROVIDER: "resend",
					RESEND_API_KEY: "re_fixture",
				},
			},
			checkPasswordSafety: async () => "allowed",
			admit: async () => ({ allowed: true, retryAfter: 0 }),
			defer: () => {
				throw new Error("No mail should be sent.");
			},
		};
		const route = "/project-admin/require-password-reset";
		const command = { userId: id };
		const call = project(undefined, undefined, { adminDeletion, recovery });
		const old = cookies(await call("/sign-in/email", credentials));
		await db.query(
			`INSERT INTO "verification"(id,identifier,value,"expiresAt") VALUES ('old-link',$1,$2,now()+interval '1 hour'),('old-code',$3,'fixture',now()+interval '1 hour')`,
			[
				"reset-password:" + "L".repeat(24),
				id,
				"forget-password-otp-" + credentials.email,
			],
		);
		expect((await call(route, command)).status).toBe(403);
		expect(
			(
				await project(undefined, undefined, { adminDeletion })(
					route,
					command,
					"console=ok",
				)
			).status,
		).toBe(409);
		expect(
			(
				await project(undefined, undefined, {
					adminDeletion,
					recovery: { ...recovery, email: { environment: {} } },
				})(route, command, "console=ok")
			).status,
		).toBe(409);
		expect(() =>
			project(undefined, undefined, {
				adminDeletion,
				recovery: {
					...recovery,
					resetCallbackURLs: ["https://elsewhere.example/reset-password"],
				},
			}),
		).toThrow("Invalid authentication callback");
		await db.query('UPDATE "user" SET "emailVerified"=false WHERE id=$1', [id]);
		expect((await call(route, command, "console=ok")).status).toBe(409);
		await db.query('UPDATE "user" SET "emailVerified"=true WHERE id=$1', [id]);
		expect(
			await (await call("/get-session", undefined, old)).json(),
		).toMatchObject({ user: { id } });
		const tasks = project(undefined, { selectOrganization: true });
		const pending = cookies(await tasks("/sign-in/email", credentials));
		expect((await call(route, command, "console=ok")).status).toBe(200);
		expect(
			(
				await db.query(
					`SELECT id FROM "verification" WHERE id IN ('old-link','old-code')`,
				)
			).rowCount,
		).toBe(0);
		expect(
			await (await call("/get-session", undefined, old)).json(),
		).toBeNull();
		expect((await tasks("/session-tasks/status", {}, pending)).status).toBe(
			401,
		);
		expect(
			await (await call("/sign-in/email", credentials)).json(),
		).toMatchObject({ code: "PASSWORD_RESET_REQUIRED" });
		// Rehashing the existing credential must never substitute for a verified recovery.
		await db.query('UPDATE "account" SET password=$2 WHERE "userId"=$1', [
			id,
			await hash(password, 4),
		]);
		expect(
			await (await call("/sign-in/email", credentials)).json(),
		).toMatchObject({ code: "PASSWORD_RESET_REQUIRED" });
		const token = "P".repeat(24);
		const otp = await createProjectEngineStore(db, schemaName).transaction(
			(client) =>
				createOwnedProjectEmailOtpProof(schemaName).issue(
					client,
					projectEmailOtpIdentifier("forget-password", credentials.email),
				),
		);
		expect(
			await (
				await call("/email-otp/reset-password", {
					email: credentials.email,
					otp,
					password,
				})
			).json(),
		).toMatchObject({ code: "PASSWORD_REQUIREMENTS_NOT_MET" });
		await db.query(
			`INSERT INTO "verification"(id,identifier,value,"expiresAt") VALUES ('recovery',$1,$2,now()+interval '1 minute')`,
			["reset-password:" + token, id],
		);
		expect(
			await (
				await call("/reset-password", { token, newPassword: password })
			).json(),
		).toMatchObject({ code: "PASSWORD_REQUIREMENTS_NOT_MET" });
		expect(
			await (await call("/sign-in/email", credentials)).json(),
		).toMatchObject({ code: "PASSWORD_RESET_REQUIRED" });
		expect(
			(await call("/reset-password", { token, newPassword: password + "-new" }))
				.status,
		).toBe(200);
		expect(
			(
				await call("/sign-in/email", {
					...credentials,
					password: password + "-new",
				})
			).status,
		).toBe(200);
		expect((await call(route, command, "console=ok")).status).toBe(200);
		const fresh = await createProjectEngineStore(db, schemaName).transaction(
			(client) =>
				createOwnedProjectEmailOtpProof(schemaName).issue(
					client,
					projectEmailOtpIdentifier("forget-password", credentials.email),
				),
		);
		expect(
			(
				await call("/email-otp/reset-password", {
					email: credentials.email,
					otp: fresh,
					password: password + "-again",
				})
			).status,
		).toBe(200);
		expect(
			(
				await call("/sign-in/email", {
					...credentials,
					password: password + "-again",
				})
			).status,
		).toBe(200);
	});

	it("keeps pending MFA setup isolated by project, browser origin and attempt budget", async () => {
		const { id, credentials } = await setupMember();
		const policy = { requireMfaEnrollment: true };
		const otherOrigin = "https://other.example";
		const call = project(undefined, policy, { trustedOrigins: [otherOrigin] });
		const pending = cookies(await call("/sign-in/email", credentials));
		expect(
			await (await call("/session-tasks/status", {}, pending)).json(),
		).toMatchObject({ task: "enroll-mfa" });
		expect(
			(
				await call("/session-tasks/status", {}, pending, {
					origin: otherOrigin,
				})
			).status,
		).toBe(401);
		const otherSchema = "allauth_project_" + randomUUID().replaceAll("-", "");
		const other = project(undefined, policy, {
			project: { slug, schemaName: otherSchema },
		});
		await db.query('CREATE SCHEMA "' + otherSchema + '"');
		await db.query(`CREATE TABLE "${otherSchema}"."allauthSessionTask" (LIKE "allauthSessionTask" INCLUDING ALL);
			CREATE TABLE "${otherSchema}"."rateLimit" (LIKE "rateLimit" INCLUDING ALL)`);
		expect((await other("/session-tasks/status", {}, pending)).status).toBe(
			401,
		);
		for (let index = 0; index < 8; index++)
			expect(
				(await call("/session-tasks/verify-mfa", { code: "123456" }, pending))
					.status,
			).toBe(400);
		expect(
			(await call("/session-tasks/start-mfa", { password }, pending)).status,
		).toBe(401);
		expect(
			(await db.query('SELECT id FROM "session" WHERE "userId"=$1', [id]))
				.rowCount,
		).toBe(0);
	});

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
			`SELECT type FROM "allauthEvent" WHERE type='security.account-locked' AND "userId"='owner'`,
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
