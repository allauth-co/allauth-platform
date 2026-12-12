import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import type { RegistrationPolicy } from "../auth-policy/registration";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { createProjectEmailSignInStore } from "./owned-project-email-sign-in-store";
import { createOwnedProjectEngine } from "./owned-project-engine";
import { createProjectEngineStore } from "./owned-project-engine-store";
import { createProjectRegistration } from "./registration";
import { reviewRegistration } from "./registration-admin";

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
				])
					await migration(file);
				await client.query("RESET search_path");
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
