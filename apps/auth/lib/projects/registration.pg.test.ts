import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import {
	afterAll,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import type { RegistrationPolicy } from "../auth-policy/registration";
import type { AuthEnvironment } from "../configuration";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { projectPostgresFixture } from "../testing/project-postgres-fixture";
import { createProjectEmailSignInStore } from "./owned-project-email-sign-in-store";
import { createOwnedProjectEngine } from "./owned-project-engine";
import { createProjectEngineStore } from "./owned-project-engine-store";
import { createProjectRegistration } from "./registration";
import {
	registrationAdministration,
	reviewRegistration,
} from "./registration-admin";

const management = vi.hoisted(() => ({
	environment: vi.fn(),
	database: vi.fn(),
}));
vi.mock("../auth-environment", () => ({
	getAuthEnvironment: management.environment,
}));
vi.mock("../workspaces/authorization", async (original) => ({
	...(await original<typeof import("../workspaces/authorization")>()),
	requireWorkspacePrincipal: () => ({
		user: { id: "manager" },
		session: { id: "current" },
	}),
}));
vi.mock("./registry", async (original) => ({
	...(await original<typeof import("./registry")>()),
	projectRegistryPool: management.database,
	getProject: () => project,
}));

const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const origin = "https://accounts.example";
const terms = { version: "v1", url: "https://example.com/terms" };
const restricted: RegistrationPolicy = {
	mode: "waitlist",
	allow: ["example.com"],
	deny: ["blocked@example.com"],
	blockAliases: true,
	blockDisposable: true,
	terms,
};
const policy = { ...defaultAuthPolicy, registration: restricted };
const project = {
	slug: "admission-test",
	id: randomUUID(),
	workspaceId: randomUUID(),
	schemaName: "allauth_project_" + randomUUID().replaceAll("-", ""),
};
const signingSecret = "fixture-only-" + randomUUID();
const settings = {
	prefix: "__Secure-allauth_project_admission-test.",
	secure: true,
	projectId: project.id,
	policy: restricted,
	signingSecret,
};
const admission = createProjectRegistration(settings);
function request(path: string, input?: unknown, cookie = "", caller = origin) {
	return new Request(origin + "/api/auth/" + path, {
		method: input === undefined ? "GET" : "POST",
		headers: { origin: caller, cookie, "content-type": "application/json" },
		body: input === undefined ? undefined : JSON.stringify(input),
	});
}
function proof() {
	return admission
		.acceptTerms({ ...terms, accepted: true })
		.headers.get("set-cookie")!
		.split(";")[0]!;
}

describe.skipIf(!existsSync(marker))(
	"registration controls in disposable PostgreSQL",
	() => {
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		let admin: Pool;
		let database: Pool;
		let store: ReturnType<typeof createProjectEngineStore>;
		let engine: ReturnType<typeof createOwnedProjectEngine>;
		let address = 19;
		beforeEach(() => {
			address++;
		});
		beforeAll(async () => {
			const fixture = JSON.parse(readFileSync(marker, "utf8"));
			const url = projectPostgresFixture(fixture);
			admin = new Pool({ connectionString: url.href });
			await admin.query('CREATE DATABASE "' + name + '"');
			url.pathname = "/" + name;
			database = new Pool({ connectionString: url.href });
			const client = await database.connect();
			try {
				const migration = (file: string) =>
					client.query(
						readFileSync(
							new URL(`../../migrations/${file}.sql`, import.meta.url),
							"utf8",
						),
					);
				for (const file of [
					"001-initial-auth",
					"002-control-plane",
					"003-projects",
					"005-free-plugins",
					"007-auth-configuration",
					"028-tenant-billing",
					"029-managed-services",
				])
					await migration(file);
				await client.query(`CREATE SCHEMA "${project.schemaName}"`);
				await client.query(`SET search_path TO "${project.schemaName}"`);
				for (const file of [
					"001-initial-auth",
					"002-control-plane",
					"005-free-plugins",
					"006-analytics",
					"030-auth-methods",
					"033-registration",
					"038-project-session-security",
					"040-session-tasks",
					"042-profile-emails",
				])
					await migration(file);
				await client.query(
					`INSERT INTO "allauthRegistration"(id,email,status,"expiresAt") VALUES ($1,'legacy@example.com','invited',now()+interval '1 day')`,
					[randomUUID()],
				);
				await migration("047-registration-delivery");
				await client.query("RESET search_path");
				await client.query(
					`INSERT INTO public."allauthProject"(id,name,slug,"schemaName","primaryOrigin","brokerClientId","brokerSecret","proxyVersion","createdBy")
				VALUES ($1,'Fixture',$2,$3,$4,'fixture','placeholder','1','owner')`,
					[project.id, project.slug, project.schemaName, origin],
				);
				await migration("008-application-environments");
				await migration("009-workspaces");
				await client.query(`INSERT INTO public."user"(id,name,email,"emailVerified") VALUES ('manager','Manager','manager@example.com',true),('owner','Owner','owner@example.com',true);
					INSERT INTO public."session"(id,"userId",token,"expiresAt","updatedAt") VALUES ('current','manager','fixture',now()+interval '1 hour',now())`);
				await client.query(
					`INSERT INTO public."allauthWorkspace"(id,name,slug) VALUES ($1,'Test workspace','test-workspace')`,
					[project.workspaceId],
				);
				await client.query(
					`INSERT INTO public."allauthWorkspaceMember"(id,"workspaceId","userId",role) VALUES ('first',$1,'owner','owner'),('second',$1,'manager','admin')`,
					[project.workspaceId],
				);
				await client.query(
					'UPDATE public."allauthProject" SET "workspaceId"=$1',
					[project.workspaceId],
				);
				management.database.mockReturnValue(database);
				management.environment.mockReturnValue({
					...deliveryEnv,
					ALLAUTH_AUTH_URL: origin,
				});
				await client.query(
					`INSERT INTO public."allauthAuthConfiguration" (id,policy,version,"updatedBy") VALUES ($1,$2,1,'actor')`,
					[project.id, JSON.stringify(policy)],
				);
			} finally {
				client.release();
			}
			store = createProjectEngineStore(database, project.schemaName);
			engine = createOwnedProjectEngine({
				database,
				project,
				policy,
				baseURL: origin,
				basePath: "/api/auth",
				signingSecret,
				trustedIP: () => "203.0.113." + address,
				trustedOrigins: [],
				managedServices: {
					env: {},
					scope: { realmId: project.id, workspaceId: project.workspaceId },
				},
				signUp: {
					admit: async () => ({ allowed: true, retryAfter: 0 }),
					checkPasswordSafety: async () => "allowed",
					verification: {
						callbackURLs: [origin + "/account"],
						defer: () => {},
						send: async () => {
							throw new Error("Fixture must not send email.");
						},
					},
				},
			});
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
		const change = (input: unknown) =>
			store.transaction((client) =>
				reviewRegistration(client, project, "manager", input),
			);
		const entry = async (email: string) =>
			(
				await database.query(
					`SELECT id,version,status FROM "${project.schemaName}"."allauthRegistration" WHERE email=$1`,
					[email],
				)
			).rows[0] as { id: string; version: number; status: string } | undefined;
		const signUp = (email: string, cookie: string) =>
			engine.dispatch(
				request(
					"sign-up/email",
					{
						email,
						name: "Fixture",
						password: "fixture-register-password",
					},
					cookie,
				),
			);

		const provider = vi.fn(
			async (_mail: {
				to: string;
				subject: string;
				html: string;
				text: string;
			}) => ({}),
		);
		const deliveryEnv: AuthEnvironment = {
			AUTH_RUNTIME: "node",
			ALLAUTH_AUTH_SECRET: signingSecret,
			EMAIL_FROM: "access@example.com",
			EMAIL: { send: provider },
		};
		const notify = (input: unknown, env = deliveryEnv) => {
			const browser = request("registration");
			browser.headers.set("x-real-ip", "192.0.2." + address);
			return store.transaction((client) =>
				reviewRegistration(client, project, "manager", input, {
					env,
					request: browser,
				}),
			);
		};
		const messageStatus = async (email: string) =>
			(
				await database.query(
					`SELECT "mailStatus",version,"expiresAt" FROM "${project.schemaName}"."allauthRegistration" WHERE email=$1`,
					[email],
				)
			).rows[0];
		it("preserves old invitations on upgrade and blocks restricted or previously claimed addresses", async () => {
			expect(await messageStatus("legacy@example.com")).toMatchObject({
				version: 1,
				mailStatus: null,
			});
			const email = "guarded@example.com";
			const invite = { action: "invite", email, sendEmail: true };
			await expect(
				notify(invite, {
					...deliveryEnv,
					ALLAUTH_PROJECT_ADMISSION_TEST_EMAIL_ALIASES: JSON.stringify({
						[email]: "reserved",
					}),
				}),
			).rejects.toMatchObject({ statusCode: 400 });
			await database.query(
				`INSERT INTO "${project.schemaName}"."allauthSecurityRule"(id,type,value,reason) VALUES ('restricted','email-domain','example.com','Test restriction')`,
			);
			try {
				await expect(notify(invite)).rejects.toMatchObject({ statusCode: 403 });
			} finally {
				await database.query(
					`DELETE FROM "${project.schemaName}"."allauthSecurityRule" WHERE id='restricted'`,
				);
			}
			await database.query(
				`INSERT INTO "${project.schemaName}"."user"(id,name,email,"emailVerified") VALUES ('existing-profile','Existing','existing-profile@example.com',true)`,
			);
			await database.query(
				`INSERT INTO "${project.schemaName}"."allauthProfileEmail"(mailbox,id,"userId",email,"verifiedAt") VALUES (sha256(convert_to($1::text,'UTF8')),$2,'existing-profile',$1,now())`,
				[email, randomUUID()],
			);
			await expect(notify(invite)).rejects.toMatchObject({ statusCode: 409 });
			expect(await entry(email)).toBeUndefined();
			expect(provider).not.toHaveBeenCalled();
		});
		it("protects delivery and status with current workspace authority, and avoids leaking provider failures", async () => {
			provider.mockClear();
			const email = "console@example.com";
			const invite = { action: "invite", email, sendEmail: true };
			const post = (body: object, headers: Record<string, string> = {}) => {
				const browser = request("registration", body);
				browser.headers.set("x-real-ip", "192.0.2.200");
				for (const [key, value] of Object.entries(headers))
					browser.headers.set(key, value);
				return registrationAdministration(browser, project.slug);
			};
			const list = () =>
				registrationAdministration(request("registration"), project.slug);
			expect(
				(await post(invite, { origin: "https://other.example" })).status,
			).toBe(403);
			expect(
				(await post(invite, { authorization: "Bearer fixture" })).status,
			).toBe(403);
			await database.query(
				`UPDATE public."allauthWorkspaceMember" SET role='member' WHERE "userId"='manager'`,
			);
			expect((await post(invite)).status).toBe(403);
			expect((await list()).status).toBe(403);
			await database.query(
				`UPDATE public."allauthWorkspaceMember" SET role='admin' WHERE "userId"='manager'`,
			);
			expect(provider).not.toHaveBeenCalled();
			expect(await (await post(invite)).json()).toEqual({
				success: true,
				mailStatus: "accepted",
			});
			expect((await post(invite)).status).toBe(409);
			expect(provider).toHaveBeenCalledOnce();
			expect(await (await list()).json()).toMatchObject({
				items: expect.arrayContaining([
					expect.objectContaining({
						email,
						status: "invited",
						mailStatus: "accepted",
						mailAttemptedAt: expect.any(String),
					}),
				]),
			});
			provider.mockRejectedValueOnce(
				new Error("do not expose provider details"),
			);
			const failed = await post({
				...invite,
				email: "provider-error@example.com",
			});
			expect(failed.status).toBe(502);
			expect(await failed.json()).toEqual({
				mailStatus: "failed",
				error:
					"The review was saved, but email delivery was not confirmed. Check the invitation list before retrying.",
			});
			expect((await entry("provider-error@example.com"))?.status).toBe(
				"invited",
			);
		});
		it("keeps grants manual by default and consumes each explicit request only once after commit", async () => {
			provider.mockClear();
			const email = "invite@example.com";
			expect(await notify({ action: "invite", email })).toBeUndefined();
			const row = (await entry(email))!;
			expect((await messageStatus(email)).mailStatus).toBeNull();
			const send = { action: "send", id: row.id, version: row.version };
			const dispatch = (await notify(send))!;
			expect(provider).not.toHaveBeenCalled();
			expect((await messageStatus(email)).mailStatus).toBe("reserved");
			await expect(notify(send)).rejects.toMatchObject({ statusCode: 409 });
			expect(
				(await Promise.all([dispatch(database), dispatch(database)])).sort(),
			).toEqual(["accepted", "cancelled"]);
			expect(provider).toHaveBeenCalledOnce();
			const mail = provider.mock.calls[0][0];
			expect(mail.to).toBe(email);
			expect(mail.text).toContain(origin + "/sign-up");
			expect(mail.html).not.toContain(row.id);
			expect(mail.html).not.toContain(signingSecret);
			expect((await messageStatus(email)).mailStatus).toBe("accepted");
			await expect(
				notify({ ...send, version: row.version + 1 }),
			).rejects.toMatchObject({ statusCode: 429 });
			await database.query(
				`UPDATE "${project.schemaName}"."rateLimit" SET "lastRequest"=0 WHERE key LIKE 'registration-mail-invited:%'`,
			);
			const same = await messageStatus(email);
			const retry = (await notify({ ...send, version: same.version }))!;
			provider.mockRejectedValueOnce(new Error("secret provider failure"));
			expect(await retry(database)).toBe("failed");
			expect(await messageStatus(email)).toMatchObject({
				mailStatus: "failed",
				expiresAt: same.expiresAt,
			});
			expect((await entry(email))?.status).toBe("invited");
		});
		it("sends a manager-requested receipt without a link and an independent waitlist approval", async () => {
			provider.mockClear();
			const email = "mail-waiting@example.com";
			expect(
				(await engine.dispatch(request("registration/request", { email })))
					.status,
			).toBe(202);
			expect(provider).not.toHaveBeenCalled();
			const waiting = (await entry(email))!;
			const receipt = (await notify({
				action: "send",
				id: waiting.id,
				version: waiting.version,
			}))!;
			expect(await receipt(database)).toBe("accepted");
			expect(provider.mock.calls[0][0].text).toContain("pending review");
			expect(provider.mock.calls[0][0].html).not.toContain("/sign-up");
			const current = (await entry(email))!;
			expect(current.status).toBe("waiting");
			const approval = (await notify({
				action: "approve",
				id: current.id,
				version: current.version,
				sendEmail: true,
			}))!;
			expect(await approval(database)).toBe("accepted");
			expect(provider.mock.calls[1][0].subject).toContain("approved");
			expect(provider.mock.calls[1][0].text).toContain(origin + "/sign-up");
			expect((await entry(email))?.status).toBe("approved");
		});
		it("aborts revoked and expired sends, and rejects invalid mail settings before granting access", async () => {
			provider.mockClear();
			const email = "aborted@example.com";
			const invite = { action: "invite", email, sendEmail: true };
			for (const env of [
				{ ...deliveryEnv, ALLAUTH_AUTH_SECRET: "" },
				{
					...deliveryEnv,
					EMAIL_PROVIDER: "resend" as const,
					RESEND_API_KEY: "private invalid key",
				},
			]) {
				await expect(notify(invite, env)).rejects.toMatchObject({
					statusCode: 503,
				});
				expect(await entry(email)).toBeUndefined();
			}
			await expect(
				notify({ ...invite, url: "https://other.example" }),
			).rejects.toThrow();
			const dispatch = (await notify(invite))!;
			const row = (await entry(email))!;
			await change({ action: "revoke", id: row.id, version: row.version });
			expect(await dispatch(database)).toBe("cancelled");
			expect((await signUp(email, proof())).status).toBe(403);
			const later = "expired-invite@example.com";
			const second = (await notify({ ...invite, email: later }))!;
			await database.query(
				`UPDATE "${project.schemaName}"."allauthRegistration" SET "expiresAt"=now()-interval '1 minute' WHERE email=$1`,
				[later],
			);
			expect(await second(database)).toBe("cancelled");
			expect((await signUp(later, proof())).status).toBe(403);
			expect(provider).not.toHaveBeenCalled();
		});
		it("rechecks policy at dispatch and reports a provider-confirmed delivery separately", async () => {
			provider.mockClear();
			const email = "reviewed@example.com";
			const dispatch = (await notify({
				action: "invite",
				email,
				sendEmail: true,
			}))!;
			await database.query(
				'UPDATE public."allauthAuthConfiguration" SET policy=$1 WHERE id=$2',
				[{ ...policy, signUpEnabled: false }, project.id],
			);
			try {
				expect(await dispatch(database)).toBe("cancelled");
				expect(provider).not.toHaveBeenCalled();
			} finally {
				await database.query(
					'UPDATE public."allauthAuthConfiguration" SET policy=$1 WHERE id=$2',
					[policy, project.id],
				);
			}
			const recipient = "delivered@example.com";
			const simulated = vi.fn(async () =>
				Response.json({ success: true, result: { delivered: [recipient] } }),
			);
			vi.stubGlobal("fetch", simulated);
			try {
				const mail = (await notify(
					{ action: "invite", email: recipient, sendEmail: true },
					{
						...deliveryEnv,
						EMAIL: undefined,
						CLOUDFLARE_ACCOUNT_ID: "a".repeat(32),
						CLOUDFLARE_EMAIL_API_TOKEN: "fixture",
					},
				))!;
				expect(await mail(database)).toBe("delivered");
				expect((await messageStatus(recipient)).mailStatus).toBe("delivered");
				expect(simulated).toHaveBeenCalledOnce();
			} finally {
				vi.unstubAllGlobals();
			}
		});
		it("checks trusted IPv4, mapped addresses, IPv6 and country before account insertion", async () => {
			const input = request("sign-up/email");
			input.headers.set("x-real-ip", "198.51.100.8");
			input.headers.set("cf-ipcountry", "NZ");
			for (const [ip, region, allowed] of [
				["192.0.2.7", "NZ", false],
				["::ffff:192.0.2.7", "NZ", false],
				["2001:db8:ab::9", "NZ", false],
				["2001:db8:ac::9", "NZ", true],
				["198.51.100.1", "AU", false],
				["198.51.100.1", "NZ", true],
				["198.51.100.1", null, false],
				[null, "NZ", false],
				["unknown", "NZ", false],
			] as const) {
				const gate = createProjectRegistration({
					...settings,
					projectId: undefined,
					trustedIP: () => ip,
					country: async () => region,
					policy: {
						...restricted,
						mode: "open",
						terms: undefined,
						blockedCountries: ["AU"],
						blockedNetworks: ["192.0.2.0/24", "2001:db8:ab::/48"],
					},
				});
				expect(gate.publicSettings).toEqual({ mode: "open" });
				const reserved = await store.transaction((client) =>
					gate.reserve(client, input, "region@example.com"),
				);
				expect(!!reserved).toBe(allowed);
			}
		});
		it("keeps waitlist responses neutral and does not retain blocked addresses", async () => {
			const email = "region-wait@example.com";
			const gate = createProjectRegistration({
				...settings,
				projectId: undefined,
				trustedIP: () => "203.0.113.7",
				policy: { ...restricted, blockedNetworks: ["203.0.113.7/32"] },
			});
			const result = await store.transaction((client) =>
				gate.requestAccess(client, { email }, request("registration/request")),
			);
			expect(result.status).toBe(202);
			expect(await result.json()).toEqual({ received: true });
			expect(await entry(email)).toBeUndefined();
		});
		it("exposes public settings only and refuses cross-origin, stale and incomplete terms receipts", async () => {
			const config = await engine.dispatch(request("sdk/config"));
			expect(await config.json()).toMatchObject({
				registration: { mode: "waitlist", terms },
			});
			expect(JSON.stringify(admission.publicSettings)).not.toContain(
				"blocked@example.com",
			);
			const accept = { ...terms, accepted: true };
			expect(
				(
					await engine.dispatch(
						request("registration/accept", accept, "", "https://other.example"),
					)
				).status,
			).toBe(403);
			for (const input of [
				{ ...accept, accepted: false },
				{ ...accept, version: "old" },
				{ ...accept, url: "https://other.example/" },
			]) {
				const response = await engine.dispatch(
					request("registration/accept", input),
				);
				expect(response.status).toBe(400);
				expect(response.headers.has("set-cookie")).toBe(false);
			}
			const response = await engine.dispatch(
				request("registration/accept", accept),
			);
			expect(response.status).toBe(200);
			expect(response.headers.get("set-cookie")).toContain("HttpOnly");
			expect(response.headers.get("set-cookie")).toContain("Secure");
		});

		it("protects the queue from enumeration, stale reviews and duplicate requests", async () => {
			const email = "waiting@example.com";
			for (const value of [email.toUpperCase(), email, "blocked@example.com"]) {
				const response = await engine.dispatch(
					request("registration/request", { email: value }),
				);
				expect(response.status).toBe(202);
				expect(await response.json()).toEqual({ received: true });
			}
			expect(
				(await engine.dispatch(request("registration/request", { email })))
					.status,
			).toBe(429);
			expect(await entry("blocked@example.com")).toBeUndefined();
			const waiting = (await entry(email))!;
			expect(waiting).toMatchObject({ status: "waiting", version: 1 });
			const review = {
				action: "approve",
				id: waiting.id,
				version: waiting.version,
			};
			await change(review);
			await expect(change(review)).rejects.toMatchObject({ statusCode: 409 });
			const approved = (await entry(email))!;
			expect(approved.status).toBe("approved");
			await change({
				action: "revoke",
				id: approved.id,
				version: approved.version,
			});
			expect((await entry(email))?.status).toBe("revoked");
			expect((await signUp(email, proof())).status).toBe(403);
		});

		it("binds a one-use approval to the exact email, current policy and terms receipt", async () => {
			const email = "approved@example.com";
			await change({ action: "invite", email });
			await expect(
				change({ action: "invite", email: "blocked@example.com" }),
			).rejects.toMatchObject({ statusCode: 400 });
			const cookie = proof();
			for (const token of [
				"",
				cookie + "x",
				proof().replace("registration=", "other="),
			])
				expect((await signUp(email, token)).status).toBe(403);
			expect((await signUp("other@example.com", cookie)).status).toBe(403);
			expect((await signUp(email, cookie)).status).toBe(200);
			expect((await entry(email))?.status).toBe("used");
			const next = "next@example.com";
			await change({ action: "invite", email: next });
			expect((await signUp(next, cookie)).status).toBe(403);
			expect((await entry(next))?.status).toBe("invited");
			const result =
				await database.query(`SELECT "termsVersion",email FROM "${project.schemaName}"."allauthRegistrationAcceptance" a
			JOIN "${project.schemaName}"."user" u ON u.id=a."userId"`);
			expect(result.rows).toEqual([{ termsVersion: "v1", email }]);
		});

		it("rechecks grant revocation between proof issue and verification, and retains existing sign-in", async () => {
			const email = "passwordless@example.com";
			const browser = request("sign-in/email-otp", {}, proof());
			const mail = createProjectEmailSignInStore({
				database,
				schemaName: project.schemaName,
				policy,
				registration: admission,
				completeSignIn: async () => Response.json({ ok: true }),
			});
			expect(await mail.issueMagic({ email }, browser)).toBeNull();
			await change({ action: "invite", email });
			const code = await mail.issueOtp({ email }, browser);
			expect(code).toBeTruthy();
			const invited = (await entry(email))!;
			await change({
				action: "revoke",
				id: invited.id,
				version: invited.version,
			});
			expect(await mail.verifyOtp({ email }, code!, browser)).toMatchObject({
				status: "signup-disabled",
			});
			await change({ action: "invite", email });
			const token = await mail.issueMagic({ email }, browser);
			expect(await mail.verifyMagic(token!, browser, {})).toMatchObject({
				status: "authenticated",
			});
			const existing = request("sign-in/email-otp", {});
			const login = await mail.issueOtp({ email }, existing);
			expect(await mail.verifyOtp({ email }, login!, existing)).toMatchObject({
				status: "authenticated",
			});
		});

		it("rolls back a grant and its terms receipt when account creation fails", async () => {
			const email = "rollback@example.com";
			await change({ action: "invite", email });
			const browser = request("sign-in/email-otp", {}, proof());
			const mail = createProjectEmailSignInStore({
				database,
				schemaName: project.schemaName,
				policy,
				registration: admission,
				completeSignIn: async () => Response.json({}, { status: 403 }),
			});
			const token = await mail.issueMagic({ email }, browser);
			expect(await mail.verifyMagic(token!, browser, {})).toMatchObject({
				status: "rejected",
			});
			expect((await entry(email))?.status).toBe("invited");
			expect(await mail.issueOtp({ email }, browser)).toBeTruthy();
		});

		it("serializes concurrent use of one receipt and keeps the other grant available", async () => {
			const emails = ["concurrent1@example.com", "concurrent2@example.com"];
			const cookie = proof();
			for (const email of emails) await change({ action: "invite", email });
			const responses = await Promise.all(
				emails.map((email) => signUp(email, cookie)),
			);
			expect(responses.map((response) => response.status).sort()).toEqual([
				200, 403,
			]);
			const entries = await Promise.all(emails.map(entry));
			expect(entries.map((row) => row?.status).sort()).toEqual([
				"invited",
				"used",
			]);
		});

		it("invalidates expired and declined requests and checks the latest policy inside the commit", async () => {
			const email = "later@example.com";
			await store.transaction((client) =>
				admission.requestAccess(client, { email }),
			);
			const waiting = (await entry(email))!;
			await change({
				action: "decline",
				id: waiting.id,
				version: waiting.version,
			});
			const browser = request("registration/accept", {}, proof());
			const allowed = () =>
				store.transaction((client) =>
					admission.reserve(client, browser, email),
				);
			expect(await allowed()).toBeNull();
			await change({ action: "invite", email });
			expect(await allowed()).toBeTypeOf("function");
			const next = {
				...restricted,
				mode: "invite-only" as const,
				terms: { ...terms, version: "v2" },
			};
			await database.query(
				`UPDATE public."allauthAuthConfiguration" SET policy=$2 WHERE id=$1`,
				[project.id, JSON.stringify({ ...policy, registration: next })],
			);
			try {
				expect(await allowed()).toBeNull();
				const updated = createProjectRegistration({
					...settings,
					policy: next,
				});
				expect(
					await store.transaction((client) =>
						updated.reserve(client, browser, email),
					),
				).toBeNull();
				const accepted = updated.acceptTerms({ ...next.terms, accepted: true });
				const current = request(
					"sign-up/email",
					{},
					accepted.headers.get("set-cookie")!.split(";")[0],
				);
				expect(
					await store.transaction((client) =>
						updated.reserve(client, current, email),
					),
				).toBeTypeOf("function");
				await database.query(
					`UPDATE "${project.schemaName}"."allauthRegistration" SET "expiresAt"=now() WHERE email=$1`,
					[email],
				);
				expect(
					await store.transaction((client) =>
						updated.reserve(client, current, email),
					),
				).toBeNull();
			} finally {
				await database.query(
					`UPDATE public."allauthAuthConfiguration" SET policy=$2 WHERE id=$1`,
					[project.id, JSON.stringify(policy)],
				);
			}
		});
	},
);
