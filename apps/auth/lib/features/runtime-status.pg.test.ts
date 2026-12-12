import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
} from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { parseDiscovery } from "../managed/oauth-documents";
import { presetDocuments } from "../managed/oauth-preset-fixtures";
import { saveOAuth } from "../managed/oauth-storage";
import type { Project } from "../projects/registry";
import { updateIntegration } from "../tenant-billing/configuration";
import { initialSettings } from "../tenant-billing/settings";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { runtimeInventory, runtimeOverview } from "./runtime-status";

const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
const env = {
	ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
	SCIM_CREDENTIAL_HASH_SECRET: "k".repeat(32),
	ALLAUTH_TWILIO_ACCOUNT_SID: "AC" + "a".repeat(32),
	ALLAUTH_TWILIO_VERIFY_SERVICE_SID: "VA" + "b".repeat(32),
	ALLAUTH_TWILIO_AUTH_TOKEN: "secret-token",
	ALLAUTH_TURNSTILE_SITE_KEY: "fixture-site",
	ALLAUTH_TURNSTILE_SECRET_KEY: "secret-turnstile",
};
const schema = "allauth_project_" + randomUUID().replaceAll("-", "");
const project: Project = {
	id: randomUUID(),
	slug: "test-app",
	name: "Fixture",
	workspaceId: randomUUID(),
	applicationId: randomUUID(),
	schemaName: schema,
	environment: "development",
	primaryOrigin: "https://app.example.test",
	origins: ["https://app.example.test", "https://preview.example.test"],
	brokerClientId: "broker",
	brokerSecret: "fixture",
	proxyVersion: "1",
	createdBy: "owner",
	createdAt: new Date(),
	updatedAt: new Date(),
};

describe.skipIf(!existsSync(marker))(
	"Features follows live environment settings",
	() => {
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		let admin: Pool;
		let db: Pool;
		beforeAll(async () => {
			const fixture: { container: string; DATABASE_URL: string } = JSON.parse(
				readFileSync(marker, "utf8"),
			);
			const url = new URL(fixture.DATABASE_URL);
			if (
				fixture.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error(
					"Only the isolated local AllAuth fixture is permitted.",
				);
			admin = new Pool({ connectionString: url.href, max: 1 });
			await admin.query(`CREATE DATABASE "${name}"`);
			url.pathname = "/" + name;
			db = new Pool({ connectionString: url.href, max: 1 });
			const migration = (file: string) =>
				readFileSync(
					new URL("../../migrations/" + file + ".sql", import.meta.url),
					"utf8",
				);
			for (const file of [
				"001-initial-auth",
				"003-projects",
				"007-auth-configuration",
				"010-custom-domains",
				"012-project-google-provider",
				"028-tenant-billing",
				"029-managed-services",
				"032-oauth-integrations",
				"043-tenant-revenue",
			])
				await db.query(migration(file));
			await db.query(
				`CREATE SCHEMA "${schema}";SET search_path TO "${schema}";` +
					migration("001-initial-auth") +
					";" +
					migration("002-control-plane") +
					";SET search_path TO public;",
			);
			await db.query(
				`INSERT INTO public."allauthProject" (id,name,slug,"schemaName","primaryOrigin","brokerClientId","brokerSecret","proxyVersion","createdBy")
			VALUES ($1,'App','test-app',$2,$3,'broker','secret','1','owner')`,
				[project.id, schema, project.primaryOrigin],
			);
		}, 30000);
		beforeEach(async () => {
			await db.query("BEGIN");
		});
		afterEach(async () => {
			await db.query("ROLLBACK");
		});
		afterAll(async () => {
			if (db) await db.end();
			if (admin)
				try {
					await dropClosedFixtureDatabase(admin, name);
				} finally {
					await admin.end();
				}
		});

		it("omits unused providers, checks exact environment origins and detects missing recovery email", async () => {
			const initial = await runtimeOverview(env, project, db);
			expect(initial.checks.map((check) => check.id)).toEqual([
				"email",
				"origins",
				"signin",
			]);
			expect(initial.checks[0]?.ready).toBe(false);
			const mail = {
				...env,
				ALLAUTH_PROJECT_TEST_APP_EMAIL_PROVIDER: "resend",
				ALLAUTH_PROJECT_TEST_APP_EMAIL_FROM: "test@example.com",
				ALLAUTH_PROJECT_TEST_APP_RESEND_API_KEY: "re_private",
			};
			const configured = await runtimeOverview(mail, project, db);
			expect(configured.checks.every((check) => check.ready)).toBe(true);
			const platform = await runtimeOverview(mail, undefined, db);
			expect(platform.checks.find((check) => check.id === "email")?.ready).toBe(
				false,
			);
			const production = await runtimeOverview(
				mail,
				{
					...project,
					environment: "production",
					origins: ["http://localhost:3010"],
				},
				db,
			);
			expect(
				production.checks.find((check) => check.id === "origins")?.ready,
			).toBe(false);
			await db.query(
				'INSERT INTO public."allauthDomainPair"(id,"projectId",domain) VALUES ($1,$2,$3)',
				[randomUUID(), project.id, "example.com"],
			);
			const domains = await runtimeOverview(mail, project, db);
			expect(
				domains.checks.find((check) => check.id === "domains")?.ready,
			).toBe(false);
			expect(JSON.stringify(domains.checks)).not.toMatch(
				/re_private|example.com|test-app/,
			);
		});

		it("checks stored provider credentials without testing them remotely or sharing them across environments", async () => {
			const appEnv = { ...env, ALLAUTH_AUTH_SECRET: "a".repeat(32) };
			const metadata = presetDocuments[0]!;
			const client = await db.connect();
			try {
				await saveOAuth(
					client,
					project.id,
					appEnv,
					{
						enabled: true,
						version: 0,
						popup: false,
						previews: project.origins.slice(1),
						issuer: metadata.issuer,
						label: "GitLab",
						clientId: "private-id",
						secret: "private-value",
					},
					parseDiscovery(metadata.issuer, metadata),
				);
			} finally {
				client.release();
			}
			const working = await runtimeOverview(appEnv, project, db);
			expect(working.checks.find((check) => check.id === "oidc")?.ready).toBe(
				true,
			);
			expect(
				working.checks.find((check) => check.id === "preview")?.ready,
			).toBe(true);
			const rotated = await runtimeOverview(
				{ ...appEnv, ALLAUTH_AUTH_SECRET: "b".repeat(32) },
				project,
				db,
			);
			expect(rotated.checks.find((check) => check.id === "oidc")?.ready).toBe(
				false,
			);
			const stale = await runtimeOverview(
				appEnv,
				{ ...project, origins: [project.primaryOrigin] },
				db,
			);
			expect(stale.checks.find((check) => check.id === "preview")?.ready).toBe(
				false,
			);
			const publicRealm = await runtimeOverview(appEnv, undefined, db);
			expect(publicRealm.checks.some((check) => check.id === "oidc")).toBe(
				false,
			);
			expect(JSON.stringify([working, rotated, stale])).not.toMatch(
				/private-id|private-value|gitlab.com|aaaaaaaa/,
			);
		});

		it("checks encrypted sandbox credentials and failed deliveries without calling a billing provider", async () => {
			const local = { ...env, ALLAUTH_AUTH_SECRET: "s".repeat(32) };
			await updateIntegration(db, local, project, "owner", {
				version: 0,
				usageKey: "keep",
				settings: {
					...initialSettings,
					enabled: true,
					provider: "stripe",
					plans: [{ code: "pro", product: "price", label: "Pro" }],
				},
				secrets: {
					apiKey: "sk_test_fixture-only",
					webhookSecret: "whsec_fixture-only",
				},
			});
			const billing = async () =>
				(await runtimeOverview(local, project, db)).checks.find(
					(check) => check.id === "billing",
				);
			expect((await billing())?.ready).toBe(true);
			await db.query(
				`INSERT INTO public."allauthTenantEvent" ("projectId",provider,id,kind,reference,attempts) VALUES ($1,'stripe','event','webhook','customer',8)`,
				[project.id],
			);
			expect((await billing())?.ready).toBe(false);
			await db.query(
				'UPDATE public."allauthTenantEvent" SET "completedAt"=now() WHERE "projectId"=$1',
				[project.id],
			);
			expect((await billing())?.ready).toBe(true);
			expect(
				JSON.stringify(await runtimeOverview(local, project, db)),
			).not.toContain("fixture-only");
		});

		it("flags unenrolled active users and retired support origins when required", async () => {
			await db.query(
				`INSERT INTO public."allauthAuthConfiguration" (id,policy,version,"updatedBy") VALUES ($1,$2,1,'owner')`,
				[
					project.id,
					{
						...defaultAuthPolicy,
						mfaMode: "required",
						signUpEnabled: false,
						supportAccess: {
							enabled: true,
							callbackUrl:
								"https://preview.example.test/api/allauth/support/callback",
						},
					},
				],
			);
			await db.query(
				`INSERT INTO "${schema}"."user" (id,email,name,"emailVerified") VALUES ('person','first@example.com','Person',true)`,
			);
			const pending = await runtimeOverview(env, project, db);
			expect(pending.checks.find((check) => check.id === "mfa")?.ready).toBe(
				false,
			);
			expect(
				pending.checks.find((check) => check.id === "support")?.ready,
			).toBe(true);
			await db.query(`UPDATE "${schema}"."user" SET "twoFactorEnabled"=true`);
			const changed = await runtimeOverview(
				env,
				{ ...project, origins: [project.primaryOrigin] },
				db,
			);
			expect(changed.checks.find((check) => check.id === "mfa")?.ready).toBe(
				true,
			);
			expect(
				changed.checks.find((check) => check.id === "support")?.ready,
			).toBe(false);
		});

		it("checks every active directory binding and separates operator and customer SSO", async () => {
			await db.query(`INSERT INTO public."user" (id,email,name,"emailVerified") VALUES ('person','one@example.com','Person',true);
			INSERT INTO public."organization" (id,name,slug,"createdAt") VALUES ('org','Org','org',now());
			INSERT INTO public."ssoProvider" (id,issuer,"providerId",domain,"domainVerified","oidcConfig","organizationId","userId")
				VALUES ('provider','https://id.example.org','directory','example.org',false,'{"clientId":"directory","clientSecret":"sso-private"}','org','person');
			INSERT INTO public."scimManagedConnection" (id,"creationRequestId","connectionId","provisioningDomainId",status,revision,"createdAt","createdBy")
				VALUES ('binding','req','directory-conn','organization:org','active',1,now(),'person');
			INSERT INTO public."allauthDirectory"(id,"providerId","organizationId","connectionId","createdAt") VALUES ('dir','directory','org','directory-conn',now());
			INSERT INTO public."scimManagedCredential" (id,"connectionRecordId","credentialId","tokenDigest","hashVersion","activeSlotKey",status,"serializedScopes","expiresAt","createdAt","createdBy")
				VALUES ('credential','binding','token','digest','v1','slot','active','["scim.users.read"]',now()+interval '1 day',now(),'person');`);
			const check = async () =>
				(await runtimeOverview(env, undefined, db)).checks.filter((row) =>
					["sso", "scim"].includes(row.id),
				);
			expect((await check()).map((row) => row.ready)).toEqual([false, false]);
			await db.query('UPDATE public."ssoProvider" SET "domainVerified"=true');
			const ready = await check();
			expect(ready.map((row) => row.ready)).toEqual([true, true]);
			expect(JSON.stringify(ready)).not.toMatch(
				/sso-private|example.org|digest/,
			);
			const customer = await runtimeOverview(env, project, db);
			expect(
				customer.checks.some((row) => ["sso", "scim"].includes(row.id)),
			).toBe(false);
			await db.query(
				'UPDATE public."scimManagedCredential" SET "expiresAt"=now()',
			);
			expect((await check()).find((row) => row.id === "scim")?.ready).toBe(
				false,
			);
		});

		it("derives all 39 entries from the selected realm without disclosing credentials", async () => {
			const before = await runtimeInventory(env, project, db);
			expect(new Set(before.map((v) => v.id)).size).toBe(39);
			expect(before.find((v) => v.id === "phone-number")?.status).toBe(
				"optional",
			);
			await db.query(
				`INSERT INTO public."allauthAuthConfiguration" (id,policy,version,"updatedBy") VALUES ($1,$2,1,'owner')`,
				[
					project.id,
					{
						...defaultAuthPolicy,
						signUpEnabled: false,
						emailAndPasswordEnabled: false,
					},
				],
			);
			await db.query(
				`INSERT INTO public."allauthServicePolicy" ("realmId",version,policy) VALUES ($1,1,$2)`,
				[project.id, { sms: true, challenge: true, travel: false }],
			);
			await db.query(
				`INSERT INTO public."allauthTenantIntegration" ("projectId",settings,version,credentials,"updatedBy") VALUES ($1,$2,1,'secret-ciphertext','owner')`,
				[
					project.id,
					{
						...initialSettings,
						enabled: true,
						provider: "stripe",
						plans: [{ code: "pro", product: "price", label: "Pro" }],
						dub: { enabled: true, event: "Signup" },
					},
				],
			);
			const issuer = "https://identity.example.com";
			await db.query(
				`INSERT INTO public.oauth_integration ("realmId",version,policy) VALUES ($1,1,$2)`,
				[
					project.id,
					{
						popup: true,
						previews: project.origins.slice(1),
						provider: {
							enabled: true,
							label: "Identity",
							clientId: "id",
							encryptedSecret: "secret-oidc",
							metadata: {
								issuer,
								jwks_uri: issuer + "/keys",
								token_endpoint: issuer + "/token",
								authorization_endpoint: issuer + "/authorize",
								id_token_signing_alg_values_supported: ["RS256"],
							},
						},
					},
				],
			);
			await db.query(`INSERT INTO "${schema}"."oauthClient" (id,"clientId","clientDiscoveryId","referenceId","redirectUris","grantTypes")
			VALUES ('doc','url','url','allauth:cimd','[]','["authorization_code"]'), ('device','device',null,null,'[]','["urn:ietf:params:oauth:grant-type:device_code"]')`);
			const live = await runtimeInventory(env, project, db);
			const { checks } = await runtimeOverview(
				{ ...env, ALLAUTH_TURNSTILE_SECRET_KEY: "" },
				project,
				db,
			);
			for (const id of ["oidc", "billing", "sms", "challenge", "signin"])
				expect(checks.find((check) => check.id === id)?.ready, id).toBe(false);
			expect(JSON.stringify(checks)).not.toMatch(
				/secret-token|secret-oidc|secret-ciphertext|secret-turnstile/,
			);
			for (const id of [
				"phone-number",
				"captcha",
				"oauth-proxy",
				"oauth-popup",
				"cimd",
				"device-authorization",
				"stripe",
				"dub",
			])
				expect(live.find((row) => row.id === id)?.status, id).toBe("enabled");
			for (const id of [
				"username",
				"anonymous",
				"autumn",
				"commet",
				"polar",
				"chargebee",
				"creem",
			])
				expect(live.find((row) => row.id === id)?.status, id).toBe("optional");
			expect(JSON.stringify(live)).not.toMatch(
				/secret-token|secret-oidc|secret-ciphertext|secret-turnstile/,
			);
			const paused = await runtimeInventory(
				{ ...env, ALLAUTH_TURNSTILE_SECRET_KEY: "" },
				project,
				db,
			);
			expect(paused.find((v) => v.id === "phone-number")?.status).toBe(
				"provider-required",
			);
			const platform = await runtimeInventory(env, undefined, db);
			for (const id of [
				"phone-number",
				"captcha",
				"oauth-proxy",
				"oauth-popup",
				"stripe",
				"dub",
				"cimd",
			])
				expect(platform.find((row) => row.id === id)?.status, id).toBe(
					"optional",
				);
			const production = await runtimeInventory(
				env,
				{ ...project, environment: "production" },
				db,
			);
			expect(production.find((row) => row.id === "oauth-proxy")?.status).toBe(
				"optional",
			);
		});
	},
);
