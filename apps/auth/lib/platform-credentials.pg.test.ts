import { createHmac, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createPlatformIssuer } from "./platform-issuer";
import { dropClosedFixtureDatabase } from "./testing/postgres-fixture";

vi.mock("./projects/owned-project-password-safety", () => ({
	createOwnedProjectPasswordSafety: () => async () => "allowed",
}));

const fixture = new URL(
	"../../../.secrets/local-postgres.json",
	import.meta.url,
);
const origin = "https://platform-credentials.example";
const accountEmail = "existing@example.com";
const password = "fixture-password-creating";
const changed = "fixture-password-replaced";
const messages: { to: string; html: string }[] = [];
const env = {
	AUTH_RUNTIME: "node",
	ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
	ALLAUTH_TWILIO_ACCOUNT_SID: "AC" + "a".repeat(32),
	ALLAUTH_TWILIO_VERIFY_SERVICE_SID: "VA" + "a".repeat(32),
	ALLAUTH_TWILIO_AUTH_TOKEN: "fixture",
	GITHUB_CLIENT_ID: "github-fixture",
	GITHUB_CLIENT_SECRET: "github-test-secret",
	MICROSOFT_CLIENT_ID: "microsoft-fixture",
	MICROSOFT_CLIENT_SECRET: "microsoft-test-secret",
	SCIM_CREDENTIAL_HASH_SECRET:
		"isolated-platform-directory-verification-secret",
	ALLAUTH_AUTH_URL: origin,
	ALLAUTH_AUTH_SECRET: "synthetic-platform-credentials-verification-secret",
	EMAIL: {
		async send(message: { to: string; html: string }) {
			messages.push(message);
		},
	},
};

describe.skipIf(!existsSync(fixture))(
	"shared platform credential routes",
	() => {
		const dbName = `allauth_hosted_${randomUUID().replaceAll("-", "")}`;
		let admin: Pool | undefined;
		let db: Pool;
		let issuer: ReturnType<typeof createPlatformIssuer>;
		beforeAll(async () => {
			const config = JSON.parse(readFileSync(fixture, "utf8"));
			const url = new URL(config.DATABASE_URL);
			if (
				config.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error("An isolated local PostgreSQL fixture is required.");
			admin = new Pool({ connectionString: url.href, max: 1 });
			await admin.query(`CREATE DATABASE "${dbName}"`);
			url.pathname = "/" + dbName;
			db = new Pool({ connectionString: url.href, max: 4 });
			for (const name of [
				"001-initial-auth.sql",
				"002-control-plane.sql",
				"003-projects.sql",
				"004-webhooks.sql",
				"005-free-plugins.sql",
				"006-analytics.sql",
				"007-auth-configuration.sql",
				"008-application-environments.sql",
				"009-workspaces.sql",
				"029-managed-services.sql",
				"030-auth-methods.sql",
				"031-travel.sql",
				"032-oauth-integrations.sql",
			]) {
				await db.query(
					readFileSync(
						new URL(`../migrations/${name}`, import.meta.url),
						"utf8",
					),
				);
			}
			issuer = createPlatformIssuer(db, env);
		});
		afterAll(async () => {
			await db?.end();
			if (admin) {
				try {
					await dropClosedFixtureDatabase(admin, dbName);
				} finally {
					await admin.end();
				}
			}
		});
		async function route(path: string, body?: unknown, cookie?: string) {
			const provider =
				body && typeof body === "object" && "provider" in body
					? body.provider
					: null;
			const request = new Request(new URL(path, origin), {
				method: body ? "POST" : "GET",
				headers: {
					"x-real-ip":
						provider === "github"
							? "192.0.2.41"
							: provider === "microsoft"
								? "192.0.2.42"
								: "192.0.2.40",
					origin,
					...(cookie && { cookie }),
					...(body ? { "content-type": "application/json" } : {}),
				},
				body: body ? JSON.stringify(body) : undefined,
			});
			const result = await issuer.dispatch(request);
			expect(
				result,
				"the native platform issuer should handle this route",
			).toBeDefined();
			return result!;
		}
		function latestMailLink(fragment: string) {
			const mail = messages.at(-1);
			expect(mail?.to).toBe(accountEmail);
			const link = mail?.html
				.match(/href="([^"]+)"/g)
				?.find((value) => value.includes(fragment));
			expect(link).toBeDefined();
			return new URL(link!.slice(6, -1).replaceAll("&amp;", "&"));
		}
		it("registers an account, signs in on mailbox proof, and revokes its old session on recovery", async () => {
			expect(
				(
					await route("/api/auth/sign-up/email", {
						name: "Fixture",
						email: accountEmail,
						password,
						callbackURL: "/console",
					})
				).status,
			).toBe(200);
			const verified = await route(latestMailLink("/verify-email?").href);
			expect(verified.status).toBe(302);
			expect(verified.headers.get("location")).toBe(origin + "/console");
			const cookie = verified.headers
				.getSetCookie()
				.find((value) =>
					value.startsWith("__Secure-better-auth.session_token="),
				)
				?.split(";")[0];
			expect(cookie).toBeTruthy();
			expect(
				(
					await route(
						"/api/auth/change-password",
						{ currentPassword: password, newPassword: changed },
						cookie,
					)
				).status,
			).toBe(200);
			expect(
				(
					await route("/api/auth/request-password-reset", {
						email: accountEmail,
						redirectTo: "/reset-password",
					})
				).status,
			).toBe(200);
			const callback = await route(latestMailLink("/reset-password/").href);
			expect(callback.status).toBe(302);
			const token = new URL(callback.headers.get("location")!).searchParams.get(
				"token",
			);
			expect(
				(
					await route("/api/auth/reset-password", {
						token,
						newPassword: password,
					})
				).status,
			).toBe(200);
			expect(
				(
					await route("/api/auth/reset-password", {
						token,
						newPassword: password,
					})
				).status,
			).toBe(400);
			expect((await db.query('SELECT id FROM public."session"')).rowCount).toBe(
				0,
			);
			const signedIn = await route("/api/auth/sign-in/email", {
				email: accountEmail,
				password,
			});
			expect(signedIn.status).toBe(200);
		});
		async function browser(role: string) {
			const id = randomUUID();
			const token = randomUUID();
			await db.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified",role) VALUES ($1,$2,$3,true,$4)',
				[id, role, id + "@example.com", role],
			);
			await db.query(
				`INSERT INTO public."session" (id,"userId",token,"updatedAt","expiresAt") VALUES ($1,$2,$3,now(),now()+interval '1 day')`,
				[randomUUID(), id, token],
			);
			const signature = createHmac("sha256", env.ALLAUTH_AUTH_SECRET)
				.update(token)
				.digest("base64");
			return {
				id,
				cookie:
					"__Secure-better-auth.session_token=" +
					encodeURIComponent(token + "." + signature),
			};
		}
		it("links a verified GitHub account, retrieves its profile and reuses the grant for sign-in", async () => {
			const owner = await browser("user");
			const email = owner.id + "@example.com";
			const subject = 451234;
			const grant = "github-local-test-access-token";
			const start = (link: boolean) =>
				route(
					link ? "/api/auth/link-social" : "/api/auth/sign-in/social",
					{
						provider: "github",
						callbackURL: "/account",
						disableRedirect: true,
					},
					link ? owner.cookie : undefined,
				);
			let verified = true;
			const network = vi
				.spyOn(globalThis, "fetch")
				.mockImplementation(async (input, init) => {
					const url = String(input);
					if (url === "https://github.com/login/oauth/access_token") {
						const body = new URLSearchParams(String(init?.body));
						expect(body.get("code_verifier")).toMatch(
							/^[A-Za-z0-9._~-]{43,128}$/,
						);
						expect(body.get("client_id")).toBe(env.GITHUB_CLIENT_ID);
						return Response.json({
							access_token: grant,
							token_type: "bearer",
							scope: "read:user,user:email",
						});
					}
					expect(new Headers(init?.headers).get("authorization")).toBe(
						"Bearer " + grant,
					);
					if (url === "https://api.github.com/user")
						return Response.json({
							id: subject,
							login: "local-owner",
							email: null,
						});
					if (url === "https://api.github.com/user/emails")
						return Response.json([{ email, primary: true, verified }]);
					throw new Error("Unexpected provider request");
				});
			try {
				const finish = async (link: boolean) => {
					const started = await start(link);
					expect(started.status).toBe(200);
					const auth = new URL(((await started.json()) as { url: string }).url);
					expect(auth.origin + auth.pathname).toBe(
						"https://github.com/login/oauth/authorize",
					);
					expect(auth.searchParams.get("scope")).toBe("read:user user:email");
					const state = auth.searchParams.get("state")!;
					const stateCookie = started.headers.getSetCookie()[0]!.split(";")[0]!;
					return route(
						"/api/auth/callback/github?code=fake&state=" + state,
						undefined,
						link ? owner.cookie + "; " + stateCookie : stateCookie,
					);
				};
				verified = false;
				expect((await finish(false)).headers.get("location")).toContain(
					"error=",
				);
				expect(
					(
						await db.query(
							'SELECT id FROM public."account" WHERE "userId"=$1 AND "providerId"=$2',
							[owner.id, "github"],
						)
					).rowCount,
				).toBe(0);
				verified = true;
				expect((await finish(true)).headers.get("location")).toBe(
					origin + "/account",
				);
				const rows = await db.query(
					'SELECT id,"accessToken","idToken" FROM public."account" WHERE "userId"=$1 AND "providerId"=$2',
					[owner.id, "github"],
				);
				expect(rows.rows[0].accessToken).not.toBe(grant);
				expect(rows.rows[0].idToken).toBeNull();
				const id = rows.rows[0].id;
				expect(
					await (
						await route(
							"/api/auth/get-access-token",
							{ accountId: id },
							owner.cookie,
						)
					).json(),
				).toMatchObject({
					accessToken: grant,
					scopes: ["read:user", "user:email"],
				});
				expect(
					await (
						await route(
							"/api/auth/account-info?accountId=" + id,
							undefined,
							owner.cookie,
						)
					).json(),
				).toMatchObject({
					user: { name: "local-owner", email, emailVerified: true },
					data: { login: "local-owner" },
				});
				const signedIn = await finish(false);
				expect(signedIn.headers.get("location")).toBe(origin + "/account");
				expect(
					signedIn.headers
						.getSetCookie()
						.some((cookie) => cookie.includes("last_used_login_method=github")),
				).toBe(true);
			} finally {
				network.mockRestore();
			}
		});

		it("verifies Microsoft's tenant, key, subject and nonce for browser sign-in and linked accounts", async () => {
			const owner = await browser("user");
			const tenant = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
			const identity = "70074055-4148-4f85-a060-a23c3e69c738";
			const email = owner.id + "@example.com";
			const authority = "https://login.microsoftonline.com";
			const keys = await generateKeyPair("RS256");
			const token = (nonce: string) =>
				new SignJWT({
					tid: tenant,
					oid: identity,
					email,
					verified_primary_email: [email],
					name: "Platform operator",
					nonce,
				})
					.setIssuer(authority + "/" + tenant + "/v2.0")
					.setSubject("tenant-local-subject")
					.setAudience(env.MICROSOFT_CLIENT_ID)
					.setIssuedAt()
					.setExpirationTime("5 minutes")
					.setProtectedHeader({ alg: "RS256", kid: "microsoft-fixture-key" })
					.sign(keys.privateKey);
			let nonce = "";
			const http = vi
				.spyOn(globalThis, "fetch")
				.mockImplementation(async (input) => {
					const url = String(input);
					if (url === authority + "/common/discovery/v2.0/keys")
						return Response.json({
							keys: [
								{
									...(await exportJWK(keys.publicKey)),
									alg: "RS256",
									kid: "microsoft-fixture-key",
									issuer: authority + "/{tenantid}/v2.0",
								},
							],
						});
					if (url === authority + "/common/oauth2/v2.0/token")
						return Response.json({
							access_token: "microsoft-fake-access",
							refresh_token: "microsoft-fake-refresh",
							token_type: "Bearer",
							id_token: await token(nonce),
						});
					throw new Error("Unexpected Microsoft request.");
				});
			try {
				for (const path of ["/link-social", "/sign-in/social"]) {
					const start = await route(
						"/api/auth" + path,
						{ provider: "microsoft", callbackURL: "/account" },
						owner.cookie,
					);
					expect(start.status).toBe(200);
					const url = new URL(((await start.json()) as { url: string }).url);
					expect(url.origin + url.pathname).toBe(
						authority + "/common/oauth2/v2.0/authorize",
					);
					expect(url.searchParams.get("redirect_uri")).toBe(
						origin + "/api/auth/callback/microsoft",
					);
					expect(url.searchParams.get("scope")?.split(" ")).toContain(
						"offline_access",
					);
					nonce = url.searchParams.get("nonce")!;
					expect(nonce).toBeTruthy();
					const stateCookie = start.headers.getSetCookie()[0]!.split(";")[0]!;
					const callback = await route(
						"/api/auth/callback/microsoft?code=fixture-code&state=" +
							url.searchParams.get("state"),
						undefined,
						owner.cookie + "; " + stateCookie,
					);
					expect(callback.headers.get("location")).toBe(origin + "/account");
					if (path === "/sign-in/social")
						expect(
							callback.headers
								.getSetCookie()
								.some((v) => v.includes("last_used_login_method=microsoft")),
						).toBe(true);
				}
				const account = await db.query(
					'SELECT id,"accountId" FROM public."account" WHERE "userId"=$1 AND "providerId"=$2',
					[owner.id, "microsoft"],
				);
				expect(account.rows).toHaveLength(1);
				expect(account.rows[0].accountId).toBe(identity);
				expect(
					await (
						await route(
							"/api/auth/account-info?accountId=" + account.rows[0].id,
							undefined,
							owner.cookie,
						)
					).json(),
				).toMatchObject({
					user: { name: "Platform operator", email, emailVerified: true },
				});
				const idToken = await token("direct-nonce");
				const direct = (nonce: string) =>
					route("/api/auth/sign-in/social", {
						provider: "microsoft",
						idToken: { token: idToken, nonce },
					});
				expect((await direct("wrong")).status).toBe(401);
				const directSignIn = await direct("direct-nonce");
				expect(directSignIn.status).toBe(200);
				expect(await directSignIn.json()).toMatchObject({
					user: { id: owner.id },
				});
			} finally {
				http.mockRestore();
			}
		});

		it("binds personal keys, organizations, SSO, SCIM and administrator reads to the platform authority", async () => {
			const person = await browser("user");
			const operator = await browser("admin");
			const projectCookie = person.cookie.replace(
				"better-auth.",
				"allauth_project_fixture.",
			);
			expect(
				(await route("/api/auth/api-key/list", undefined, projectCookie))
					.status,
			).toBe(401);
			const created = await route(
				"/api/auth/api-key/create",
				{ name: "Connector" },
				person.cookie,
			);
			expect(created.status).toBe(200);
			const key = (await created.json()) as { id: string; key: string };
			expect(key.key).toMatch(/^allauth_/);
			const listed = await route(
				"/api/auth/api-key/get?id=" + key.id,
				undefined,
				person.cookie,
			);
			expect(await listed.json()).toMatchObject({
				id: key.id,
				name: "Connector",
			});
			expect(
				(
					await route(
						"/api/auth/api-key/get?id=" + key.id,
						undefined,
						operator.cookie,
					)
				).ok,
			).toBe(false);
			const org = await route(
				"/api/auth/organization/create",
				{ name: "Fixture", slug: "fixture" },
				operator.cookie,
			);
			expect(org.status).toBe(200);
			expect(
				await (
					await route("/api/auth/organization/list", undefined, operator.cookie)
				).json(),
			).toEqual([expect.objectContaining({ slug: "fixture" })]);
			expect(
				await (
					await route("/api/auth/organization/list", undefined, person.cookie)
				).json(),
			).toEqual([]);
			expect(
				(await route("/api/auth/admin/list-users", undefined, person.cookie))
					.status,
			).toBe(403);
			expect(
				(await route("/api/auth/admin/list-users", undefined, operator.cookie))
					.status,
			).toBe(200);
			expect(
				(await route("/api/auth/sso/providers", undefined, person.cookie))
					.status,
			).toBe(200);
			expect((await route("/api/auth/scim/v2/Users")).status).toBe(401);
		});
		it("preserves linked-account reads, delegated agent discovery and audited platform administrator controls", async () => {
			const person = await browser("user");
			const operator = await browser("admin");
			expect(
				await (
					await route("/api/auth/list-accounts", undefined, person.cookie)
				).json(),
			).toEqual([]);
			expect((await route("/api/auth/agent-configuration")).status).toBe(200);
			expect((await route("/api/auth/agent/claim", {})).status).toBe(400);
			expect(
				(await route("/api/auth/agent/claim", { agent_id: "registered" }))
					.status,
			).toBe(401);
			expect(
				(await route("/api/auth/organization/get-organization")).status,
			).toBe(401);
			expect((await route("/api/auth/sso/callback")).status).toBe(302);
			expect((await route("/api/auth/sign-in/sso", {})).status).toBe(400);
			expect(
				(await route("/api/auth/sso/saml2/sp/acs/demo")).headers.get(
					"location",
				),
			).toBe(origin + "/auth-error?error=invalid_request");
			expect(
				(await route("/api/auth/control/security", undefined, person.cookie))
					.status,
			).toBe(403);
			expect(
				(await route("/api/auth/control/security", undefined, operator.cookie))
					.status,
			).toBe(200);
			expect(
				(await route("/api/auth/control/webhooks", undefined, operator.cookie))
					.status,
			).toBe(200);
			expect(
				(await route("/api/auth/control/overview", undefined, operator.cookie))
					.status,
			).toBe(200);
			expect(
				(
					await route(
						"/api/auth/admin/remove-user",
						{ userId: person.id },
						person.cookie,
					)
				).status,
			).toBe(403);
			const workspace = randomUUID();
			await db.query(
				`INSERT INTO public."allauthWorkspace" (id,name,slug) VALUES ($1,'Owned workspace',$2)`,
				[workspace, "w" + workspace],
			);
			await db.query(
				`INSERT INTO public."allauthWorkspaceMember" (id,"workspaceId","userId",role) VALUES ($1,$2,$3,'owner')`,
				[randomUUID(), workspace, person.id],
			);
			expect(
				(
					await route(
						"/api/auth/admin/remove-user",
						{ userId: person.id },
						operator.cookie,
					)
				).status,
			).toBe(409);
			await db.query(
				`INSERT INTO public."allauthWorkspaceMember" (id,"workspaceId","userId",role) VALUES ($1,$2,$3,'owner')`,
				[randomUUID(), workspace, operator.id],
			);
			expect(
				(
					await route(
						"/api/auth/admin/remove-user",
						{ userId: person.id },
						operator.cookie,
					)
				).status,
			).toBe(200);
			expect(
				(
					await db.query('SELECT id FROM public."user" WHERE id=$1', [
						person.id,
					])
				).rowCount,
			).toBe(0);
			const secondAdmin = await browser("admin");
			expect(
				(
					await route(
						"/api/auth/admin/remove-user",
						{ userId: operator.id },
						operator.cookie,
					)
				).status,
			).toBe(400);
			expect(
				(
					await route(
						"/api/auth/admin/remove-user",
						{ userId: secondAdmin.id },
						operator.cookie,
					)
				).status,
			).toBe(200);
			expect(
				(
					await db.query('SELECT id FROM public."user" WHERE id=$1', [
						secondAdmin.id,
					])
				).rowCount,
			).toBe(0);
		});
		it("requires organization ownership or platform administration for provisioning credentials", async () => {
			const owner = await browser("admin");
			const outsider = await browser("user");
			const org = (await (
				await route(
					"/api/auth/organization/create",
					{ name: "Directory", slug: "directory" },
					owner.cookie,
				)
			).json()) as { id: string };
			const manage = (await issuer.authEngine()).manageSCIMConsole!;
			const base = "/api/organizations/" + org.id + "/scim";
			const list = (cookie: string) =>
				manage(
					new Request(new URL(base, origin), { headers: { cookie, origin } }),
					{ operation: "list", organizationId: org.id },
				);
			expect((await list(outsider.cookie)).status).toBe(403);
			expect(await (await list(owner.cookie)).json()).toMatchObject({
				connections: [],
			});
			await db.query(
				`INSERT INTO public."ssoProvider" (id,"providerId",issuer,domain,"domainVerified","organizationId","userId") VALUES ($1,'directory-test','https://directory.example','directory.example',true,$2,$3)`,
				[randomUUID(), org.id, owner.id],
			);
			const create = await manage(
				new Request(new URL(base, origin), {
					method: "POST",
					headers: {
						cookie: owner.cookie,
						origin,
						"content-type": "application/json",
					},
					body: JSON.stringify({ providerId: "directory-test" }),
				}),
				{ operation: "create", organizationId: org.id },
			);
			expect(create.status).toBe(201);
			const directory = (await create.json()) as {
				connection: { connectionId: string };
				credential: { credentialId: string; token: string };
			};
			const id = directory.connection.connectionId;
			const revoke = await manage(
				new Request(new URL(base + "/" + id + "/revoke", origin), {
					method: "POST",
					headers: {
						cookie: owner.cookie,
						origin,
						"content-type": "application/json",
					},
					body: JSON.stringify({
						credentialId: directory.credential.credentialId,
					}),
				}),
				{ operation: "revoke", organizationId: org.id, connectionId: id },
			);
			expect(revoke.status).toBe(200);
		});
		it("preserves username lookup while rejecting untrusted callback origins", async () => {
			expect(
				await (
					await route("/api/auth/is-username-available", {
						username: "fixture",
					})
				).json(),
			).toEqual({ available: true });
			expect(
				(
					await route("/api/auth/request-password-reset", {
						email: accountEmail,
						redirectTo: "https://untrusted.example/",
					})
				).status,
			).toBe(403);
		});
		it("preserves the platform MFA challenge on SMS sign-in and never returns session tokens", async () => {
			const owner = await browser("user");
			await db.query(
				`INSERT INTO public."allauthServicePolicy" ("realmId",version,policy)
				VALUES ('platform',1,$1)`,
				[{ sms: true, challenge: false, travel: false }],
			);
			const phone = "+61411111111";
			const send = async (purpose: string, cookie?: string) => {
				const response = await route(
					"/api/auth/phone-number/send-otp",
					{ purpose, phone },
					cookie,
				);
				expect(response.status).toBe(200);
				return (await response.json()) as { id: string };
			};
			let counter = 0;
			vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
				expect(url).toMatch(/^https:\/\/verify\.twilio\.com\//);
				const sid = (init.body as URLSearchParams).get("VerificationSid");
				return Response.json({
					service_sid: env.ALLAUTH_TWILIO_VERIFY_SERVICE_SID,
					sid: sid ?? "VE" + (++counter).toString().padStart(32, "0"),
					status: sid ? "approved" : "pending",
				});
			});
			try {
				const enrol = await send("enroll", owner.cookie);
				const registered = await route(
					"/api/auth/phone-number/verify",
					{ ...enrol, code: "123456" },
					owner.cookie,
				);
				expect(registered.status).toBe(200);
				const login = () =>
					send("sign-in").then((proof) =>
						route("/api/auth/sign-in/phone-number", {
							...proof,
							code: "123456",
						}),
					);
				const response = await login();
				expect(response.status).toBe(200);
				expect(await response.json()).not.toHaveProperty("token");
				expect(
					response.headers
						.getSetCookie()
						.some((value) =>
							value.startsWith("__Secure-better-auth.session_token="),
						),
				).toBe(true);
				await db.query(
					`UPDATE "user" SET "twoFactorEnabled"=true WHERE id=$1`,
					[owner.id],
				);
				await db.query(
					`INSERT INTO "twoFactor" (id, "userId", secret, "backupCodes", verified)
					VALUES ($1,$2,'fixture','fixture',true)`,
					[randomUUID(), owner.id],
				);
				await db.query('DELETE FROM "session" WHERE "userId"=$1', [owner.id]);
				const pending = await login();
				expect(await pending.json()).toMatchObject({
					twoFactorRedirect: true,
					twoFactorMethods: ["totp"],
				});
				expect(
					pending.headers
						.getSetCookie()
						.some((value) => value.includes(".two_factor=")),
				).toBe(true);
				expect(
					(
						await db.query('SELECT id FROM "session" WHERE "userId"=$1', [
							owner.id,
						])
					).rowCount,
				).toBe(0);
			} finally {
				vi.unstubAllGlobals();
				await db.query(
					'DELETE FROM public."allauthServicePolicy" WHERE "realmId"=$1',
					["platform"],
				);
			}
		});
	},
);
