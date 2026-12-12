import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { hash } from "bcryptjs";
import { Pool } from "pg";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import type { AuthPolicy } from "../auth-policy/policy";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { projectPostgresFixture } from "../testing/project-postgres-fixture";
import { sealLegacyMfaRecord } from "./legacy-mfa-record";
import { createProjectEmailSignInStore } from "./owned-project-email-sign-in-store";
import { createOwnedProjectEngine } from "./owned-project-engine";

const mailbox = vi.hoisted(() => ({
	code: "",
	deliver: vi.fn(async () => undefined),
}));
vi.mock("../email/send", async (importOriginal) => ({
	...(await importOriginal<typeof import("../email/send")>()),
	sendAuthEmail: mailbox.deliver,
}));
vi.mock("../email/authentication", () => ({
	authenticationEmail: ({ code }: { code: string }) => {
		mailbox.code = code;
		return null;
	},
}));

const fixture = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const origin = "https://phone.fixture.example";
const slug = "phone-proof";
const basePath = "/api/projects/" + slug + "/auth";
const schemaName = "allauth_project_" + randomUUID().replaceAll("-", "");
const secret = "disposable-phone-credential-test-only";
const password = "local-only-credential";
const scope = { realmId: "sms-fixture", workspaceId: "phone-owner" };
const env = {
	ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
	ALLAUTH_TWILIO_ACCOUNT_SID: "AC" + "0".repeat(32),
	ALLAUTH_TWILIO_VERIFY_SERVICE_SID: "VA" + "1".repeat(32),
	ALLAUTH_TWILIO_AUTH_TOKEN: "mock-provider-only",
	ALLAUTH_TURNSTILE_SITE_KEY: "test-site",
	ALLAUTH_TURNSTILE_SECRET_KEY: "test-secret",
};
const sendPath = "/phone-number/send-otp";
const confirmPath = "/phone-number/confirm-sign-up";
const signupPath = "/sign-up/phone-number";
const verifyPath = "/session-tasks/verify-sms";
const settings = { phoneSignUp: true, smsSecondFactor: true };
const cookie = (response: Response) =>
	response.headers
		.getSetCookie()
		.filter((entry) => !entry.includes("Max-Age=0"))
		.map((entry) => entry.split(";", 1)[0])
		.join("; ");
const challenge = async (response: Response) => ({
	id: ((await response.json()) as { id: string }).id,
	code: "123456",
});

describe.skipIf(!existsSync(fixture))(
	"verified phone registration and separate SMS factor",
	() => {
		let admin: Pool;
		let db: Pool;
		let created = false;
		let address = 0;
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		beforeAll(async () => {
			const url = projectPostgresFixture(
				JSON.parse(readFileSync(fixture, "utf8")),
			);
			admin = new Pool({ connectionString: url.href });
			await admin.query('CREATE DATABASE "' + name + '"');
			created = true;
			url.pathname = "/" + name;
			db = new Pool({
				connectionString: url.href,
				options: "-c search_path=" + schemaName,
				max: 5,
			});
			const migration = (id: string) =>
				readFileSync(
					new URL("../../migrations/" + id + ".sql", import.meta.url),
					"utf8",
				);
			await db.query('CREATE SCHEMA "' + schemaName + '"');
			await db.query(
				"BEGIN; SET LOCAL search_path=public; " +
					migration("029-managed-services") +
					"; COMMIT",
			);
			await db.query(
				"BEGIN; SET LOCAL search_path=public; " +
					migration("007-auth-configuration") +
					"; COMMIT",
			);
			await db.query(
				`INSERT INTO public."allauthAuthConfiguration"(id,version,policy,"updatedBy") VALUES ($1,1,$2,'fixture')`,
				[
					scope.realmId,
					{ ...defaultAuthPolicy, phoneAuthentication: settings },
				],
			);
			for (const id of [
				"001-initial-auth",
				"002-control-plane",
				"005-free-plugins",
				"030-auth-methods",
				"033-registration",
				"038-project-session-security",
				"040-session-tasks",
				"042-profile-emails",
				"046-phone-proof",
				"047-registration-delivery",
				"049-authentication-attempts",
			])
				await db.query(migration(id));
			await db.query(
				`INSERT INTO public."allauthServicePolicy" ("realmId",version,policy) VALUES ($1,1,$2)`,
				[scope.realmId, { sms: true, challenge: false, travel: false }],
			);
			await db.query(
				'CREATE TABLE public."allauthTenantIntegration" ("projectId" text,settings jsonb)',
			);
		});
		afterAll(async () => {
			await db?.end();
			if (created) await dropClosedFixtureDatabase(admin, name);
			await admin?.end();
		});
		const send = vi.fn(async (url: string, init: RequestInit) => {
			const body = new URLSearchParams(String(init.body));
			if (url.startsWith("https://challenges.cloudflare.com/"))
				return Response.json({
					success: true,
					hostname: new URL(origin).hostname,
					action: body.get("response"),
				});
			if (!url.startsWith("https://verify.twilio.com/"))
				throw new Error("Unexpected external request.");
			const sid = body.get("VerificationSid");
			return Response.json({
				service_sid: env.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
				sid: sid ?? "VE" + randomUUID().replaceAll("-", ""),
				status: sid && body.get("Code") === "123456" ? "approved" : "pending",
			});
		});
		beforeEach(async () => {
			vi.stubGlobal("fetch", send);
			await db.query('UPDATE public."allauthAuthConfiguration" SET policy=$1', [
				{ ...defaultAuthPolicy, phoneAuthentication: settings },
			]);
			await db.query(
				'UPDATE public."allauthServicePolicy" SET policy=$1,version=version+1 WHERE "realmId"=$2',
				[{ sms: true, challenge: false, travel: false }, scope.realmId],
			);
		});
		afterEach(() => {
			vi.unstubAllGlobals();
			send.mockClear();
		});
		const deliveries: Array<() => Promise<void>> = [];
		function project(overrides: Partial<AuthPolicy> = {}) {
			const policy = {
				...defaultAuthPolicy,
				signUpEnabled: true,
				requireEmailVerification: true,
				phoneAuthentication: settings,
				...overrides,
			};
			const engine = createOwnedProjectEngine({
				database: db,
				project: { slug, schemaName },
				baseURL: origin,
				basePath,
				signingSecret: secret,
				trustedIP: (req) => req.headers.get("x-real-ip"),
				trustedOrigins: ["https://other.example"],
				policy,
				managedServices: { env, scope },
				emailAliases: { "reserved@example.test": "reserved" },
				emailSignIn: {
					publicLinkBaseURL: origin + basePath,
					callbackURLs: [origin + "/account", origin + "/sign-in"],
					email: {
						environment: {
							EMAIL_FROM: "auth@example.test",
							EMAIL_PROVIDER: "resend",
							RESEND_API_KEY: "re_fixture",
						},
					},
					admit: async () => ({ allowed: true, retryAfter: 0 }),
					defer: (job) => deliveries.push(job),
				},
			});
			return (
				path: string,
				body?: object,
				cookies = "",
				headers: Record<string, string> = {},
			) =>
				engine.dispatch(
					new Request(origin + basePath + path, {
						method: body ? "POST" : "GET",
						headers: {
							origin,
							cookie: cookies,
							"content-type": "application/json",
							"x-real-ip": "192.0.2." + ++address,
							...headers,
						},
						body: body ? JSON.stringify(body) : undefined,
					}),
				);
		}
		const otp = async (email: string) =>
			createProjectEmailSignInStore({
				schemaName,
				database: db,
				policy: { ...defaultAuthPolicy, signUpEnabled: true },
				completeSignIn: async () => {
					throw new Error("No direct sign-in.");
				},
			}).issueOtp({ email }, new Request(origin));
		const start = async (phone: string, call = project()) => {
			const response = await call(sendPath, { purpose: "sign-up", phone });
			expect(response.status).toBe(200);
			const pending = cookie(response);
			expect(pending).toContain(".phone_signup=");
			return { pending, proof: await challenge(response) };
		};
		it("creates a verified identity only once after independent phone and email proof", async () => {
			const call = project();
			const email = "new@example.test",
				phone = "+61400101001";
			expect(await (await call("/sdk/config")).json()).toMatchObject({
				phoneSignUp: true,
				smsSecondFactor: true,
			});
			const { pending, proof } = await start(phone, call);
			expect((await call(confirmPath, proof)).status).toBe(400);
			expect(
				(
					await call(confirmPath, proof, pending, {
						origin: "https://other.example",
					})
				).status,
			).toBe(400);
			expect(
				(await call(confirmPath, { ...proof, code: "000000" }, pending)).status,
			).toBe(400);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			expect((await call(confirmPath, proof, pending)).status).toBe(400);
			expect(
				await (await call("/get-session", undefined, pending)).json(),
			).toBeNull();
			expect(
				(await db.query('SELECT id FROM "user" WHERE email=$1', [email]))
					.rowCount,
			).toBe(0);
			const sent = await call(
				"/email-otp/send-verification-otp",
				{ email, type: "sign-in" },
				pending,
			);
			expect(await sent.json()).toEqual({ success: true });
			await deliveries.shift()?.();
			expect(mailbox.deliver).toHaveBeenCalledOnce();
			expect(mailbox.code).toMatch(/^\d{6}$/);
			const body = { email, name: "New", id: proof.id, otp: mailbox.code };
			expect(
				(await call(signupPath, { ...body, otp: "invalid" }, pending)).status,
			).toBe(400);
			expect((await call(signupPath, body, pending + "x")).status).toBe(400);
			const results = await Promise.all([
				call(signupPath, body, pending),
				call(signupPath, body, pending),
			]);
			expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
			const completed = results.find((r) => r.ok)!;
			expect(await completed.json()).toMatchObject({
				user: { email, emailVerified: true },
				session: { id: expect.any(String) },
			});
			const active = cookie(completed);
			expect(active).toContain(".session_token=");
			expect(
				await (await call("/phone-number/status", {}, active)).json(),
			).toMatchObject({
				suffix: "1001",
				phoneSignUp: true,
				smsSecondFactor: true,
			});
			expect(
				JSON.stringify((await db.query('SELECT * FROM "allauthPhone"')).rows),
			).not.toContain(phone);
			expect(
				(
					await db.query('SELECT id FROM "allauthPhoneProof" WHERE id=$1', [
						proof.id,
					])
				).rowCount,
			).toBe(0);
		});
		it("refuses existing mailboxes, reserved aliases and stale policy bindings", async () => {
			const email = "existing@example.test",
				id = randomUUID();
			await db.query(
				'INSERT INTO "user"(id,name,email,"emailVerified") VALUES ($1,$1,$2,true)',
				[id, email],
			);
			const call = project();
			const { pending, proof } = await start("+61400101002", call);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			const body = {
				email,
				id: proof.id,
				name: "Existing",
				otp: await otp(email),
			};
			expect((await call(signupPath, body, pending)).status).toBe(400);
			expect(
				(
					await call(
						signupPath,
						{ ...body, email: "reserved@example.test" },
						pending,
					)
				).status,
			).toBe(400);
			expect(
				(await db.query('SELECT 1 FROM "allauthPhone" WHERE "userId"=$1', [id]))
					.rowCount,
			).toBe(0);
			await db.query(
				'UPDATE public."allauthServicePolicy" SET version=version+1',
			);
			const fresh = "later@example.test";
			expect(
				(
					await call(
						signupPath,
						{ ...body, email: fresh, otp: await otp(fresh) },
						pending,
					)
				).status,
			).toBe(400);
			expect(
				(await db.query('SELECT id FROM "user" WHERE email=$1', [fresh]))
					.rowCount,
			).toBe(0);
		});
		/** @see ../../../../docs/content/docs/integrations/allauth-phone-verification.mdx */
		it("rechecks normalized reservations after OTP issue without using the invitation or linking an existing phone", async () => {
			const email = "legacy-owner@example.test";
			const registration = {
				mode: "invite-only" as const,
				allow: [],
				deny: [],
				blockAliases: false,
				blockDisposable: false,
			};
			await db.query('UPDATE public."allauthAuthConfiguration" SET policy=$1', [
				{ ...defaultAuthPolicy, phoneAuthentication: settings, registration },
			]);
			const call = project({ registration });
			const { pending, proof } = await start("+61400101020", call);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			await db.query(
				`INSERT INTO "allauthRegistration" (id,email,status,"expiresAt") VALUES ($1,$2,'invited',now()+interval '1 day')`,
				[randomUUID(), email],
			);
			const code = await otp(email);
			expect(code).toMatch(/^\d{6}$/);
			await db.query(
				'INSERT INTO "user"(id,name,email,"emailVerified") VALUES ($1,$1,$2,true)',
				[randomUUID(), email.toUpperCase()],
			);
			const response = await call(
				signupPath,
				{ id: proof.id, email, name: "New", otp: code },
				pending,
			);
			expect(response.status).toBe(400);
			expect(cookie(response)).not.toContain(".session_token=");
			expect(
				(
					await db.query('SELECT email FROM "user" WHERE lower(email)=$1', [
						email,
					])
				).rows,
			).toEqual([{ email: email.toUpperCase() }]);
			expect(
				(
					await db.query(
						'SELECT status FROM "allauthRegistration" WHERE email=$1',
						[email],
					)
				).rows,
			).toEqual([{ status: "invited" }]);
			expect(
				(
					await db.query("SELECT 1 FROM verification WHERE identifier=$1", [
						"sign-in-otp-" + email,
					])
				).rowCount,
			).toBe(0);
			expect(
				(
					await db.query(
						'SELECT 1 FROM "allauthPhone" p JOIN "user" u ON p."userId"=u.id WHERE lower(u.email)=$1',
						[email],
					)
				).rowCount,
			).toBe(0);
			expect(await otp(email)).toBeNull();
			await db.query('DELETE FROM "user" WHERE email=$1', [
				email.toUpperCase(),
			]);
			const fresh = await call(
				signupPath,
				{ id: proof.id, email, name: "New", otp: await otp(email) },
				pending,
			);
			expect(fresh.status).toBe(200);
			expect(cookie(fresh)).toContain(".session_token=");
			expect(
				(
					await db.query(
						'SELECT status FROM "allauthRegistration" WHERE email=$1',
						[email],
					)
				).rows,
			).toEqual([{ status: "used" }]);
		});
		it("requires an SMS factor before listing memberships, never accepts SMS as both steps", async () => {
			const call = project({ sessionTasks: { selectOrganization: true } });
			const phone = "+61400101003",
				email = "member@example.test",
				id = randomUUID();
			await db.query(
				'INSERT INTO "user"(id,name,email,"emailVerified") VALUES ($1,$1,$2,true)',
				[id, email],
			);
			await db.query(
				`INSERT INTO "account"(id,"userId","accountId","providerId",password,"updatedAt") VALUES ($1,$1,$1,'credential',$2,now())`,
				[id, await hash(password, 4)],
			);
			const active = cookie(await call("/sign-in/email", { email, password }));
			const enroll = await challenge(
				await call(sendPath, { phone, purpose: "enroll" }, active),
			);
			expect((await call("/phone-number/verify", enroll, active)).status).toBe(
				200,
			);
			await db.query(
				`INSERT INTO "organization"(id,name,slug,"createdAt") VALUES ($1,'Example',$1,now())`,
				[id],
			);
			await db.query(
				`INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ($1,$1,$1,'member',now())`,
				[id],
			);
			const signin = await call("/sign-in/email", { email, password });
			expect(await signin.json()).toEqual({
				task: "verify-sms",
				sessionTaskRedirect: true,
			});
			const pending = cookie(signin);
			expect(pending).not.toContain(".session_token=");
			expect(
				await (await call("/session-tasks/status", {}, pending)).json(),
			).toEqual({
				task: "verify-sms",
				sessionTaskRedirect: true,
				suffix: "1003",
			});
			expect(
				(
					await call(
						"/session-tasks/select-organization",
						{ organizationId: id },
						pending,
					)
				).status,
			).toBe(400);
			expect((await call(sendPath, { phone, purpose: "sign-in" })).status).toBe(
				403,
			);
			expect(
				(await call(sendPath, { phone, purpose: "second-factor" })).status,
			).toBe(403);
			const proof = await challenge(
				await call(sendPath, { phone, purpose: "second-factor" }, pending),
			);
			expect((await call("/sign-in/phone-number", proof, pending)).status).toBe(
				403,
			);
			expect((await call(confirmPath, proof, pending)).status).toBe(400);
			expect((await call(verifyPath, proof, pending + "x")).status).toBe(401);
			expect(
				(await call(verifyPath, { ...proof, code: "000000" }, pending)).status,
			).toBe(400);
			const next = await call(verifyPath, proof, pending);
			expect(await next.json()).toMatchObject({
				task: "select-organization",
				organizations: [{ id }],
				hasMore: false,
			});
			expect(cookie(next)).not.toContain(".session_token=");
			const selected = await call(
				"/session-tasks/select-organization",
				{ organizationId: id },
				pending,
			);
			expect(await selected.json()).toMatchObject({
				session: { activeOrganizationId: id },
			});
			expect((await call(verifyPath, proof, pending)).status).toBe(401);
		});
		it("enforces registration rules even after a valid phone and email proof", async () => {
			const call = project({
				registration: {
					mode: "open",
					allow: [],
					deny: ["blocked.example"],
					blockAliases: false,
					blockDisposable: false,
				},
			});
			const email = "new@blocked.example";
			const { pending, proof } = await start("+61400101005", call);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			const response = await call(
				signupPath,
				{ email, name: "New", id: proof.id, otp: await otp(email) },
				pending,
			);
			expect(response.status).toBe(400);
			expect(cookie(response)).not.toContain(".session_token=");
			expect(
				(await db.query('SELECT id FROM "user" WHERE email=$1', [email]))
					.rowCount,
			).toBe(0);
		});
		it("prevents SMS from replacing required authenticator verification or enabling password-only reauthentication", async () => {
			const email = "totp@example.test",
				id = randomUUID();
			await db.query(
				'INSERT INTO "user"(id,name,email,"emailVerified") VALUES ($1,$1,$2,true)',
				[id, email],
			);
			await db.query(
				`INSERT INTO "account"(id,"userId","accountId","providerId",password,"updatedAt") VALUES ($1,$1,$1,'credential',$2,now())`,
				[id, await hash(password, 4)],
			);
			const phone = "+61400101006";
			const setup = project({ accountSecurity: { reverificationSeconds: 60 } });
			const active = cookie(await setup("/sign-in/email", { email, password }));
			const enrolled = await challenge(
				await setup(sendPath, { phone, purpose: "enroll" }, active),
			);
			expect(
				(await setup("/phone-number/verify", enrolled, active)).status,
			).toBe(200);
			expect(
				await (await setup("/session/reverify", { password }, active)).json(),
			).toMatchObject({ code: "SIGN_IN_REQUIRED" });
			const call = project({
				signUpEnabled: false,
				mfaMode: "required",
				phoneAuthentication: { smsSecondFactor: true, phoneSignUp: false },
			});
			expect((await call("/sign-in/email", { email, password })).status).toBe(
				403,
			);
			await db.query('UPDATE "user" SET "twoFactorEnabled"=true WHERE id=$1', [
				id,
			]);
			await db.query(
				'INSERT INTO "twoFactor"(id,"userId",secret,"backupCodes",verified) VALUES ($1,$1,$2,$3,true)',
				[
					id,
					sealLegacyMfaRecord("local-totp-fixture", { secret }),
					sealLegacyMfaRecord('["abcde-fghij"]', { secret }),
				],
			);
			const pending = await call("/sign-in/email", { email, password });
			expect(await pending.json()).toMatchObject({ twoFactorRedirect: true });
			expect(cookie(pending)).not.toContain(".session_token=");
			expect(
				(
					await call(
						sendPath,
						{ phone, purpose: "second-factor" },
						cookie(pending),
					)
				).status,
			).toBe(403);
			expect((await call(sendPath, { phone, purpose: "sign-in" })).status).toBe(
				403,
			);
		});
		it("completes only the bound sign-in and invalidates pending proof on removal", async () => {
			const email = "factor@example.test",
				phone = "+61400101007";
			const call = project();
			const { pending, proof } = await start(phone, call);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			const created = await call(
				signupPath,
				{ email, name: "New", id: proof.id, otp: await otp(email) },
				pending,
			);
			const active = cookie(created);
			const signin = async () =>
				cookie(
					await call("/sign-in/email-otp", { email, otp: await otp(email) }),
				);
			const first = await signin();
			const firstChallenge = await challenge(
				await call(sendPath, { phone, purpose: "second-factor" }, first),
			);
			const final = await call(verifyPath, firstChallenge, first);
			expect(cookie(final)).toContain(".session_token=");
			expect(await final.json()).toMatchObject({ user: { email } });
			const second = await signin();
			const secondChallenge = await challenge(
				await call(sendPath, { phone, purpose: "second-factor" }, second),
			);
			expect((await call("/phone-number/remove", {}, active)).status).toBe(200);
			expect((await call(verifyPath, secondChallenge, second)).status).toBe(
				401,
			);
			expect(
				(
					await db.query('SELECT 1 FROM "allauthPhoneProof" WHERE id=$1', [
						secondChallenge.id,
					])
				).rowCount,
			).toBe(0);
		});
		it("holds attempts across provider resends and rechecks project settings at account creation", async () => {
			const call = project(),
				phone = "+61400101008",
				email = "changed@example.test";
			const { pending, proof } = await start(phone, call);
			const {
				rows: [{ sid }],
			} = await db.query('SELECT sid FROM "allauthPhoneProof" WHERE id=$1', [
				proof.id,
			]);
			expect(
				(await call(confirmPath, { ...proof, code: "000000" }, pending)).status,
			).toBe(400);
			send.mockResolvedValueOnce(
				Response.json({
					sid,
					status: "pending",
					service_sid: env.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
				}),
			);
			const resent = await call(
				sendPath,
				{ phone, purpose: "sign-up" },
				pending,
			);
			const retry = await challenge(resent);
			expect(retry.id).not.toBe(proof.id);
			expect(
				(
					await db.query(
						'SELECT attempts FROM "allauthPhoneProof" WHERE id=$1',
						[retry.id],
					)
				).rows[0]?.attempts,
			).toBe(1);
			expect((await call(confirmPath, proof, pending)).status).toBe(400);
			expect((await call(confirmPath, retry, pending)).status).toBe(200);
			await db.query('UPDATE public."allauthAuthConfiguration" SET policy=$1', [
				defaultAuthPolicy,
			]);
			expect(
				(
					await call(
						signupPath,
						{ email, id: retry.id, otp: await otp(email), name: "Test" },
						pending,
					)
				).status,
			).toBe(400);
			expect(
				(await db.query('SELECT id FROM "user" WHERE email=$1', [email]))
					.rowCount,
			).toBe(0);
		});
		it("requires a separate registration bot challenge and continues to authenticator setup", async () => {
			const sessionTasks = { requireMfaEnrollment: true };
			await db.query('UPDATE public."allauthAuthConfiguration" SET policy=$1', [
				{ ...defaultAuthPolicy, phoneAuthentication: settings, sessionTasks },
			]);
			await db.query('UPDATE public."allauthServicePolicy" SET policy=$1', [
				{ sms: true, challenge: true, travel: false },
			]);
			const call = project({ sessionTasks });
			const sent = await call(
				sendPath,
				{ phone: "+61400101009", purpose: "sign-up" },
				"",
				{ "x-allauth-challenge": "sms" },
			);
			const pending = cookie(sent);
			const proof = await challenge(sent);
			expect((await call(confirmPath, proof, pending)).status).toBe(200);
			const email = "onboarding@example.test";
			const body = { email, name: "Test", id: proof.id, otp: await otp(email) };
			expect(
				(
					await call(signupPath, body, pending, {
						"x-allauth-challenge": "sms",
					})
				).status,
			).toBe(403);
			const next = await call(signupPath, body, pending, {
				"x-allauth-challenge": "register",
			});
			expect(await next.json()).toEqual({
				sessionTaskRedirect: true,
				task: "enroll-mfa",
			});
			expect(cookie(next)).not.toContain(".session_token=");
			expect(
				await (await call("/session-tasks/status", {}, cookie(next))).json(),
			).toMatchObject({ task: "enroll-mfa", passwordRequired: false });
		});
		it("preserves disabled defaults, validates bot actions and bounds SMS attempts", async () => {
			const phone = "+61400101004";
			expect(
				(
					await project({ phoneAuthentication: undefined })(sendPath, {
						phone,
						purpose: "sign-up",
					})
				).status,
			).toBe(403);
			expect(send).not.toHaveBeenCalled();
			await db.query('UPDATE public."allauthServicePolicy" SET policy=$1', [
				{ sms: true, challenge: true, travel: false },
			]);
			const call = project();
			const body = { phone, purpose: "sign-up" };
			expect((await call(sendPath, body)).status).toBe(403);
			const response = await call(sendPath, body, "", {
				"x-allauth-challenge": "sms",
			});
			const pending = cookie(response);
			const proof = await challenge(response);
			for (let i = 0; i < 5; i++)
				expect(
					(await call(confirmPath, { ...proof, code: "000000" }, pending))
						.status,
				).toBe(400);
			expect((await call(confirmPath, proof, pending)).status).toBe(400);
			expect(send).toHaveBeenCalledTimes(7);
		});
	},
);
