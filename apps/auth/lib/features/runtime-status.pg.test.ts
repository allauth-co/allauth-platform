import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import type { Project } from "../projects/registry";
import { initialSettings } from "../tenant-billing/settings";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { runtimeInventory } from "./runtime-status";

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
				"012-project-google-provider",
				"028-tenant-billing",
				"029-managed-services",
				"032-oauth-integrations",
			])
				await db.query(migration(file));
			await db.query(
				`CREATE SCHEMA "${schema}";SET search_path TO "${schema}";` +
					migration("001-initial-auth") +
					";SET search_path TO public;",
			);
			await db.query(
				`INSERT INTO public."allauthProject" (id,name,slug,"schemaName","primaryOrigin","brokerClientId","brokerSecret","proxyVersion","createdBy")
			VALUES ($1,'App','test-app',$2,$3,'broker','secret','1','owner')`,
				[project.id, schema, project.primaryOrigin],
			);
		}, 30000);
		afterAll(async () => {
			if (db) await db.end();
			if (admin)
				try {
					await dropClosedFixtureDatabase(admin, name);
				} finally {
					await admin.end();
				}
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
