import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createProjectEngineStore } from "../projects/owned-project-engine-store";
import { readIssuerClient } from "../projects/owned-project-issuer-client";
import { createOwnedProjectOAuth } from "../projects/owned-project-oauth";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { parseClientDocument, parseDiscovery } from "./oauth-documents";
import { presetDocuments } from "./oauth-preset-fixtures";
import { twitchIssuer } from "./oauth-presets";
import {
	approveDocument,
	disableDocument,
	listDocuments,
	oauthConfiguration,
	providerOptions,
	readOAuth,
	saveOAuth,
} from "./oauth-storage";

const transport = vi.hoisted(() =>
	vi.fn<(request: Request) => Promise<Response>>(),
);
vi.mock("../projects/owned-project-https", async (original) => ({
	...(await original<typeof import("../projects/owned-project-https")>()),
	fetchPublicProjectHttps: transport,
}));
const marker = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
describe.skipIf(!existsSync(marker))(
	"managed OAuth in disposable PostgreSQL",
	() => {
		const name = "allauth_hosted_" + randomUUID().replaceAll("-", "");
		const env = { ALLAUTH_AUTH_SECRET: "s".repeat(32) };
		const issuer = "https://signin.example.com";
		const metadata = parseDiscovery(issuer, {
			issuer,
			jwks_uri: issuer + "/keys",
			token_endpoint: issuer + "/token",
			authorization_endpoint: issuer + "/authorize",
			id_token_signing_alg_values_supported: ["RS256"],
		});
		let admin: Pool;
		let database: Pool;
		let store: ReturnType<typeof createProjectEngineStore>;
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
			store = createProjectEngineStore(database, "public");
			for (const file of [
				"001-initial-auth",
				"002-control-plane",
				"004-webhooks",
				"005-free-plugins",
				"006-analytics",
				"016-invitation-import-provenance",
				"032-oauth-integrations",
			])
				await database.query(
					readFileSync(
						new URL("../../migrations/" + file + ".sql", import.meta.url),
						"utf8",
					),
				);
		});
		afterAll(async () => {
			if (database) {
				await database.end();
				await dropClosedFixtureDatabase(admin, name);
			}
			await admin?.end();
		});
		it("defaults off, isolates secrets, enforces versions and disables without deleting credentials", async () => {
			const input = {
				version: 0,
				popup: true,
				previews: [],
				enabled: true,
				label: "Example",
				issuer,
				clientId: "example",
				secret: "test-secret-value",
			};
			await store.transaction((db) =>
				saveOAuth(db, "platform", env, input, metadata),
			);
			await expect(
				store.transaction((db) =>
					saveOAuth(db, "platform", env, input, metadata),
				),
			).rejects.toMatchObject({ statusCode: 409 });
			const saved = await readOAuth(database, "platform");
			expect(JSON.stringify(saved)).not.toContain(input.secret);
			expect(JSON.stringify(oauthConfiguration(saved))).not.toContain(
				saved.policy.provider?.encryptedSecret,
			);
			expect(
				providerOptions(saved, "platform", env, issuer + "/api/auth"),
			).toMatchObject({
				oauthPopup: true,
				allauth_oidc: { clientId: input.clientId, clientSecret: input.secret },
			});
			expect(
				providerOptions(
					await readOAuth(database, "other"),
					"other",
					env,
					issuer + "/api/auth",
				),
			).toEqual({});
			await store.transaction((db) =>
				saveOAuth(db, "platform", env, {
					version: 1,
					popup: false,
					previews: [],
					enabled: false,
				}),
			);
			expect(
				providerOptions(
					await readOAuth(database, "platform"),
					"platform",
					env,
					issuer + "/api/auth",
				),
			).toEqual({});
		});
		it("creates a real public PKCE client, refreshes only a prior import, and disables the client", async () => {
			const url = "https://app.example.com/app.json";
			const document = parseClientDocument(url, {
				client_id: url,
				client_name: "My app",
				redirect_uris: ["https://app.example.com/callback"],
			});
			await store.transaction((db) =>
				approveDocument(db, "public", document, 0),
			);
			expect(
				await store.transaction((db) => readIssuerClient(db, url)),
			).toMatchObject({
				clientId: url,
				requirePKCE: true,
				skipConsent: false,
				disabled: false,
				tokenEndpointAuthMethod: "none",
				clientSecret: null,
			});
			await expect(
				store.transaction((db) => approveDocument(db, "public", document, 0)),
			).rejects.toMatchObject({ statusCode: 409 });
			await store.transaction((db) =>
				approveDocument(
					db,
					"public",
					{ ...document, client_name: "Updated" },
					1,
				),
			);
			expect(await listDocuments(database, "public")).toMatchObject([
				{ clientId: url, name: "Updated", version: 2 },
			]);
			await store.transaction((db) => disableDocument(db, "public", url, 2));
			expect(
				await store.transaction((db) => readIssuerClient(db, url)),
			).toMatchObject({ disabled: true });
		});

		it.each([
			metadata,
			...presetDocuments,
		])("verifies $issuer with one-use state, PKCE and nonce before browser completion", async (discovery) => {
			const { issuer: signInIssuer } = discovery;
			const providerMetadata = parseDiscovery(signInIssuer, discovery);
			const twitch = signInIssuer === twitchIssuer;
			const email = "one@" + new URL(signInIssuer).hostname;
			const accountId = randomUUID();
			const origin = "https://platform.example.com";
			const complete = vi.fn(async () =>
				Response.redirect(origin + "/done", 302),
			);
			const oauth = createOwnedProjectOAuth({
				project: { schemaName: "public", slug: "platform" },
				database,
				baseURL: origin,
				basePath: "/api/auth",
				signingSecret: env.ALLAUTH_AUTH_SECRET,
				signUpEnabled: true,
				requireEmailVerification: true,
				trustedOrigins: [],
				defaultErrorURL: origin + "/error",
				complete,
				allauth_oidc: {
					metadata: providerMetadata,
					clientId: "fixture",
					clientSecret: "fixture-client-secret",
					version: 1,
					label: "Demo",
					redirectURI: origin + "/api/auth/callback/allauth_oidc",
				},
			});
			const { privateKey, publicKey } = await generateKeyPair("RS256");
			const key = {
				...(await exportJWK(publicKey)),
				alg: "RS256",
				kid: "example",
			};
			const body = {
				provider: "allauth_oidc" as const,
				callbackURL: origin + "/done",
				disableRedirect: true,
			};
			const start = async () => {
				const result = await oauth.start(
					new Request(origin + "/api/auth/sign-in/social", {
						method: "POST",
						headers: { origin, "content-type": "application/json" },
						body: JSON.stringify(body),
					}),
					body,
				);
				const data = (await result.json()) as { url: string };
				const url = new URL(data.url);
				expect(url.searchParams.get("scope")).toBe(
					twitch ? "openid user:read:email" : "openid profile email",
				);
				expect(url.searchParams.get("claims")).toBe(
					twitch
						? JSON.stringify({
								id_token: { email: null, email_verified: null },
							})
						: null,
				);
				expect(url.searchParams.get("code_challenge_method")).toBe("S256");
				expect(url.searchParams.get("redirect_uri")).toBe(
					origin + "/api/auth/callback/allauth_oidc",
				);
				const request = new Request(
					origin +
						"/api/auth/callback/allauth_oidc?code=fixture&state=" +
						url.searchParams.get("state"),
					{
						headers: {
							cookie: result.headers.getSetCookie()[0]!.split(";")[0]!,
						},
					},
				);
				return { request, nonce: url.searchParams.get("nonce")! };
			};
			let subject = accountId;
			let expectedNonce = "";
			let verified = true;
			transport.mockImplementation(async (request) => {
				if (request.url === providerMetadata.jwks_uri)
					return Response.json({ keys: [key] });
				expect(request.url).toBe(providerMetadata.token_endpoint);
				const form = new URLSearchParams(await request.text());
				if (twitch) {
					expect(request.headers.get("authorization")).toBeNull();
					expect(form.get("client_secret")).toBe("fixture-client-secret");
				} else expect(request.headers.get("authorization")).toMatch(/^Basic /);
				expect(form.get("code_verifier")?.length).toBeGreaterThan(42);
				const token = await new SignJWT({
					nonce: expectedNonce,
					email_verified: verified,
					email,
					name: "User",
				})
					.setProtectedHeader({ alg: "RS256", kid: "example" })
					.setIssuer(signInIssuer)
					.setIssuedAt()
					.setSubject(subject)
					.setAudience("fixture")
					.setExpirationTime("2m")
					.sign(privateKey);
				return Response.json({
					id_token: token,
					access_token: "example",
					token_type: "bearer",
					scope: twitch
						? ["openid", "user:read:email"]
						: "openid profile email",
				});
			});
			const accepted = await start();
			expectedNonce = accepted.nonce;
			const finished = await oauth.callback(accepted.request, "allauth_oidc");
			expect(finished.headers.get("location")).toBe(body.callbackURL);
			await oauth.callback(accepted.request, "allauth_oidc");
			const duplicate = await start();
			subject = randomUUID();
			expectedNonce = duplicate.nonce;
			await oauth.callback(duplicate.request, "allauth_oidc");
			const unverified = await start();
			verified = false;
			expectedNonce = unverified.nonce;
			await oauth.callback(unverified.request, "allauth_oidc");
			expect(complete).toHaveBeenCalledOnce();
			expect(
				(
					await database.query(
						'SELECT "accountId" FROM public."account" a JOIN public."user" u ON a."userId"=u.id WHERE u.email=$1',
						[email],
					)
				).rows,
			).toEqual([{ accountId }]);
		});
		it("keeps signed Development preview callbacks on the selected origin", async () => {
			const app = "https://app.example.com";
			const preview = "https://preview.example.com";
			const schemaName = "allauth_project_" + randomUUID().replaceAll("-", "");
			await database.query('CREATE SCHEMA "' + schemaName + '"');
			await database.query(
				'CREATE TABLE "' +
					schemaName +
					'"."verification" (LIKE public."verification" INCLUDING ALL)',
			);
			const provider = createOwnedProjectOAuth({
				project: { schemaName, slug: "example-project" },
				database,
				baseURL: issuer,
				basePath: "/api/projects/example-project/auth",
				defaultErrorURL: issuer + "/error",
				signingSecret: env.ALLAUTH_AUTH_SECRET,
				signUpEnabled: true,
				requireEmailVerification: true,
				trustedOrigins: [app, preview],
				previewOrigins: [preview],
				broker: {
					clientId: "broker",
					clientSecret: "secret",
					issuer,
					discoveryURL: issuer + "/.well-known/openid-configuration",
					redirectURI: app + "/api/allauth/callback/allauth",
				},
				google: {
					clientId: "external",
					clientSecret: "secret",
					redirectURI: app + "/api/allauth/callback/google",
				},
				complete: async () => Response.redirect(preview, 302),
			});
			const start = (destination: string, signed: boolean) => {
				const body = { provider: "google" as const, callbackURL: destination };
				return provider.start(
					new Request(
						issuer + "/api/projects/example-project/auth/sign-in/social",
						{
							method: "POST",
							headers: {
								origin: preview,
								...(signed ? { "allauth-proxy-origin": preview } : {}),
							},
							body: JSON.stringify(body),
						},
					),
					body,
				);
			};
			expect((await start(app, true)).status).toBe(403);
			for (const signed of [true, false]) {
				const response = await start(preview, signed);
				const data = (await response.json()) as { url: string };
				expect(new URL(data.url).searchParams.get("redirect_uri")).toBe(
					(signed ? preview : app) + "/api/allauth/callback/google",
				);
			}
		});
	},
);
