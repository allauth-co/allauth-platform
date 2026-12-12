import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { MCP_DEVICE_CLIENT_ID } from "./features/mcp-device";
import { createAuth } from "./legacy-auth-fixture";
import { createPlatformIssuer } from "./platform-issuer";
import {
	platformIssuerDevicePath,
	routePlatformIssuerDevice,
} from "./platform-issuer-device-routing";
import { createPlatformIssuerSessionReader } from "./platform-issuer-session";
import { createPlatformIssuerStore } from "./platform-issuer-store";
import { postgresDatabase } from "./postgres-database";
import { signProjectIssuerQuery } from "./projects/owned-project-issuer-authorization-query";
import {
	createOwnedProjectIssuerDevice,
	projectDeviceGrantType,
} from "./projects/owned-project-issuer-device";
import { maximumIssuerFormBytes } from "./projects/owned-project-issuer-http";
import { dropClosedFixtureDatabase } from "./testing/postgres-fixture";
import { virtualCredential } from "./testing/virtual-passkey";

interface SessionResponse {
	session: { id: string; userId: string; token: string; expiresAt: string };
	user: { id: string };
}

const enterpriseNetwork = vi.hoisted(() => vi.fn());
vi.mock("./projects/owned-project-sso-network", async (load) => ({
	...(await load<typeof import("./projects/owned-project-sso-network")>()),
	fetchPublicSsoEndpoint: enterpriseNetwork,
}));

const fixture = new URL(
	"../../../.secrets/local-postgres.json",
	import.meta.url,
);
const issuer = "https://platform-device.fixture.example";
const endpointBase = `${issuer}/api/auth`;
const secret = "synthetic-platform-device-session-secret";
const cookieName = "__Secure-better-auth.session_token";
const googleClient = "fixture-google-client.apps.googleusercontent.com";
const env = {
	GOOGLE_CLIENT_ID: googleClient,
	GOOGLE_CLIENT_SECRET: "synthetic-platform-google-secret",
	AUTH_RUNTIME: "node",
	ALLAUTH_AUTH_URL: issuer,
	ALLAUTH_AUTH_SECRET: secret,
	SCIM_CREDENTIAL_HASH_SECRET: "synthetic-platform-device-directory-secret",
};

function request(
	path: string,
	body?: Record<string, unknown> | URLSearchParams,
	cookie?: string,
) {
	const headers = new Headers({ "x-real-ip": "192.0.2.14" });
	if (cookie) {
		headers.set("origin", issuer);
		headers.set("cookie", cookie);
	}
	if (body && !(body instanceof URLSearchParams))
		headers.set("content-type", "application/json");
	return new Request(`${endpointBase}${path}`, {
		method: body ? "POST" : "GET",
		headers,
		body: body instanceof URLSearchParams ? body : body && JSON.stringify(body),
	});
}

describe.skipIf(!existsSync(fixture))(
	"shared OAuth and MCP device routing in PostgreSQL",
	() => {
		const databaseName = `allauth_hosted_${randomUUID().replaceAll("-", "")}`;
		let administrator: Pool | undefined;
		let database: Pool;
		let native: ReturnType<typeof createAuth>;
		let platform: ReturnType<typeof createPlatformIssuer>;
		let owned: ReturnType<typeof createOwnedProjectIssuerDevice>;
		const readBody = vi.fn((request: Request) => request.json());
		let user: string;
		let cookie: string;

		beforeAll(async () => {
			const configuration = JSON.parse(readFileSync(fixture, "utf8"));
			const url = new URL(configuration.DATABASE_URL);
			if (
				configuration.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error(
					"Only the isolated local AllAuth fixture is permitted.",
				);
			administrator = new Pool({ connectionString: url.href, max: 1 });
			await administrator.query(`CREATE DATABASE "${databaseName}"`);
			url.pathname = `/${databaseName}`;
			database = new Pool({ connectionString: url.href, max: 5 });
			for (const name of [
				"001-initial-auth.sql",
				"002-control-plane.sql",
				"004-webhooks.sql",
				"005-free-plugins.sql",
				"006-analytics.sql",
				"007-auth-configuration.sql",
				"029-managed-services.sql",
				"030-auth-methods.sql",
				"031-travel.sql",
				"032-oauth-integrations.sql",
			])
				await database.query(
					readFileSync(
						new URL(`../migrations/${name}`, import.meta.url),
						"utf8",
					),
				);
			user = randomUUID();
			const token = randomUUID();
			const signature = createHmac("sha256", secret)
				.update(token)
				.digest("base64");
			cookie = `${cookieName}=${encodeURIComponent(`${token}.${signature}`)}`;
			await database.query(
				`INSERT INTO public."user" (id,name,email,"emailVerified") VALUES ($1,'Fixture',$2,true)`,
				[user, `${user}@fixture.example`],
			);
			await database.query(
				`INSERT INTO public."session" (id,token,"userId","expiresAt","updatedAt") VALUES
			 ($1,$2,$3,now()+interval '1 hour',now())`,
				[randomUUID(), token, user],
			);
			native = createAuth(postgresDatabase(database), env);
			platform = createPlatformIssuer(database, env);
			const store = createPlatformIssuerStore(database);
			const session = createPlatformIssuerSessionReader(env);
			owned = createOwnedProjectIssuerDevice({
				database,
				schemaName: store.schemaName,
				store,
				issuer,
				endpointBase,
				platformOrigin: issuer,
				readBody,
				readSession: (request, client) => session(request.headers, client),
				trustedIP: (request) => request.headers.get("x-real-ip"),
			});
		});

		afterAll(async () => {
			await database?.end();
			if (administrator) {
				try {
					await dropClosedFixtureDatabase(administrator, databaseName);
				} finally {
					await administrator.end();
				}
			}
		});

		it("reads an installed platform session with the existing public fields and exact query flag semantics", async () => {
			const path = "/get-session?disableRefresh=false";
			const legacy = await native.handler(request(path, undefined, cookie));
			const response = await platform.dispatch(
				request(path, undefined, cookie),
			);
			expect(response?.status).toBe(200);
			const observed = (await response!.json()) as SessionResponse;
			expect(observed).toEqual(await legacy.json());
			expect(observed.session.token).toBeTypeOf("string");
			expect(observed.user).not.toHaveProperty("privateMetadata");
			expect(observed.user).not.toHaveProperty("directoryDisabled");
			expect(response!.headers.getSetCookie()).toEqual([]);
			expect(response!.headers.get("cache-control")).toBe("no-store");
			expect(response!.headers.get("pragma")).toBe("no-cache");
		});

		it("renews a remembered session for the same server bearer and keeps that bearer out of the browser response", async () => {
			const id = randomUUID();
			const token = randomUUID();
			const signed =
				token +
				"." +
				createHmac("sha256", secret).update(token).digest("base64");
			await database.query(
				`INSERT INTO public."session" (id,token,"userId","expiresAt","updatedAt")
				VALUES ($1,$2,$3,now()+interval '2 hours',now())`,
				[id, token, user],
			);
			const incoming = request("/get-session?disableRefresh=");
			incoming.headers.set(
				"authorization",
				"Bearer " + encodeURIComponent(signed),
			);
			const denied = new Request(incoming);
			denied.headers.set("origin", issuer);
			expect(await (await platform.dispatch(denied))!.json()).toBeNull();

			const renewed = await platform.dispatch(incoming);
			expect(renewed?.status).toBe(200);
			const result = (await renewed!.json()) as SessionResponse;
			expect(result.session).toMatchObject({ id, token, userId: user });
			expect(new Date(result.session.expiresAt).getTime()).toBeGreaterThan(
				Date.now() + 6 * 86400_000,
			);
			expect(renewed!.headers.get("set-auth-token")).toBe(signed);
			expect(
				renewed!.headers.getSetCookie().map((entry) => entry.split("=", 1)[0]),
			).toEqual(
				expect.arrayContaining([
					cookieName,
					cookieName + "_multi-" + token.toLowerCase(),
				]),
			);
			const repeated = await platform.dispatch(incoming);
			expect(repeated!.headers.getSetCookie()).toEqual([]);
			expect(((await repeated!.json()) as SessionResponse).session).toEqual(
				result.session,
			);
		});

		it("preserves a browser-only lifetime and never renews an impersonated session", async () => {
			const token = randomUUID();
			const id = randomUUID();
			const sign = (value: string) =>
				encodeURIComponent(
					value +
						"." +
						createHmac("sha256", secret).update(value).digest("base64"),
				);
			const proof = cookieName + "=" + sign(token);
			const {
				rows: [created],
			} = await database.query<{ expiresAt: Date }>(
				`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$2,$3,now()+interval '15 minutes',now()) RETURNING "expiresAt"`,
				[id, token, user],
			);
			for (const sample of [
				request(
					"/get-session",
					undefined,
					proof + "; __Secure-better-auth.dont_remember=" + sign("true"),
				),
				request("/get-session?disableRefresh=true", undefined, proof),
			]) {
				const response = await platform.dispatch(sample);
				expect(
					((await response!.json()) as SessionResponse).session.expiresAt,
				).toBe(created!.expiresAt.toISOString());
				expect(response!.headers.getSetCookie()).toEqual([]);
			}
			await database.query(
				'UPDATE "session" SET "impersonatedBy"=$2 WHERE id=$1',
				[id, randomUUID()],
			);
			const impersonated = await platform.dispatch(
				request("/get-session", undefined, proof),
			);
			expect(
				((await impersonated!.json()) as SessionResponse).session.expiresAt,
			).toBe(created!.expiresAt.toISOString());
			expect(impersonated!.headers.getSetCookie()).toEqual([]);
		});

		it("expires an installed session and its online grants without disturbing offline access or other sessions", async () => {
			const id = randomUUID();
			const token = randomUUID();
			const signed = encodeURIComponent(
				token +
					"." +
					createHmac("sha256", secret).update(token).digest("base64"),
			);
			const clientId = randomUUID();
			await register(clientId);
			await database.query(
				`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$2,$3,now()-interval '1 second',now())`,
				[id, token, user],
			);
			await database.query(
				`INSERT INTO "oauthRefreshToken" (id,token,"clientId","sessionId","userId","expiresAt","createdAt",scopes)
				VALUES ($1,$1,$3,$4,$5,now()+interval '1 day',now(),'["openid"]'),
				($2,$2,$3,$4,$5,now()+interval '1 day',now(),'["offline_access"]')`,
				[id + "-online", id + "-offline", clientId, id, user],
			);
			const response = await platform.dispatch(
				request(
					"/get-session",
					undefined,
					cookieName +
						"=" +
						signed +
						"; __Secure-better-auth.session_data.0=stale",
				),
			);
			expect(await response!.json()).toBeNull();
			expect(
				response!.headers
					.getSetCookie()
					.map((v) => v.split("=", 1)[0])
					.sort(),
			).toEqual([
				"__Secure-better-auth.dont_remember",
				"__Secure-better-auth.session_data",
				"__Secure-better-auth.session_data.0",
				cookieName,
			]);
			expect(
				(await database.query('SELECT id FROM "session" WHERE id=$1', [id]))
					.rowCount,
			).toBe(0);
			expect(
				(
					await database.query(
						'SELECT id FROM "oauthRefreshToken" WHERE "clientId"=$1 AND revoked IS NOT NULL',
						[clientId],
					)
				).rows,
			).toEqual([{ id: id + "-online" }]);
			expect(
				(
					await database.query(
						`SELECT metadata FROM "allauthEvent" WHERE type='session.deleted' AND "targetId"=$1`,
						[id],
					)
				).rows,
			).toEqual([{ metadata: { path: "/get-session" } }]);
		});

		it("requires the installed second factor on due renewal without a trusted device", async () => {
			const account = randomUUID();
			const tokens = [randomUUID(), randomUUID()];
			await database.query(
				'INSERT INTO "user" (id,name,email,"emailVerified","twoFactorEnabled") VALUES ($1,$1,$2,true,true)',
				[account, account + "@fixture.example"],
			);
			await database.query(
				'INSERT INTO "twoFactor" (id,secret,"backupCodes","userId",verified) VALUES ($1,$2,$3,$4,true)',
				[randomUUID(), "unused-encrypted-factor", "[]", account],
			);
			const run = async (
				token: string,
				dispatch: (req: Request) => Promise<Response | undefined>,
			) => {
				await database.query(
					`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$1,$2,now()+interval '1 hour',now())`,
					[token, account],
				);
				const signed = encodeURIComponent(
					token +
						"." +
						createHmac("sha256", secret).update(token).digest("base64"),
				);
				const response = await dispatch(
					request("/get-session", undefined, cookieName + "=" + signed),
				);
				expect(await response!.json()).toMatchObject({
					twoFactorRedirect: true,
				});
				expect(
					response!.headers
						.getSetCookie()
						.some((entry) =>
							entry.startsWith("__Secure-better-auth.two_factor="),
						),
				).toBe(true);
				expect(
					(
						await database.query('SELECT id FROM "session" WHERE token=$1', [
							token,
						])
					).rowCount,
				).toBe(0);
			};
			await run(tokens[0]!, native.handler);
			await run(tokens[1]!, platform.dispatch);
		});

		it("clears only stale cache cookies for an invalid signature and denies POST without renewing", async () => {
			const stale =
				cookieName + "=invalid; __Secure-better-auth.session_data.0=stale";
			const clean = await platform.dispatch(
				request("/get-session", undefined, stale),
			);
			expect(await clean!.json()).toBeNull();
			expect(clean!.headers.getSetCookie()).toHaveLength(1);
			expect(clean!.headers.getSetCookie()[0]).toMatch(
				/^__Secure-better-auth\.session_data\.0=;/,
			);
			const post = await platform.dispatch(request("/get-session", {}, cookie));
			expect(post?.status).toBe(405);
			expect(await post!.json()).toMatchObject({
				code: "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED",
			});
		});

		it("switches an existing signed device session, lists fresh sessions, and revokes only the selected owner's sessions", async () => {
			const a = randomUUID(),
				b = randomUUID();
			const aToken = randomUUID(),
				bToken = randomUUID(),
				sibling = randomUUID();
			const sessionCookie = (name: string, value: string) =>
				name +
				"=" +
				encodeURIComponent(
					value +
						"." +
						createHmac("sha256", secret).update(value).digest("base64"),
				);
			const jar = [
				sessionCookie(cookieName, aToken),
				sessionCookie(cookieName + "_multi-" + aToken, aToken),
				sessionCookie(cookieName + "_multi-" + bToken, bToken),
			].join("; ");
			await database.query(
				'INSERT INTO "user" (id,name,email,"emailVerified") VALUES ($1,$1,$2,true),($3,$3,$4,true)',
				[a, a + "@fixture.example", b, b + "@fixture.example"],
			);
			await database.query(
				`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES
				($1,$1,$4,now()+interval '7 days',now()), ($2,$2,$5,now()+interval '7 days',now()), ($3,$3,$4,now()+interval '7 days',now())`,
				[aToken, bToken, sibling, a, b],
			);
			const devices = await platform.dispatch(
				request("/multi-session/list-device-sessions", undefined, jar),
			);
			expect(
				((await devices!.json()) as SessionResponse[])
					.map((item) => item.user.id)
					.sort(),
			).toEqual([a, b].sort());
			const active = await platform.dispatch(
				request("/multi-session/set-active", { sessionToken: bToken }, jar),
			);
			expect(((await active!.json()) as SessionResponse).session.token).toBe(
				bToken,
			);
			expect(active!.headers.getSetCookie().join(" ")).toContain(
				sessionCookie(cookieName, bToken),
			);
			const listed = await platform.dispatch(
				request("/list-sessions", undefined, jar),
			);
			expect(
				((await listed!.json()) as SessionResponse["session"][])
					.map((item) => item.token)
					.sort(),
			).toEqual([aToken, sibling].sort());
			const revokeOthers = await platform.dispatch(
				request("/revoke-other-sessions", {}, jar),
			);
			expect(await revokeOthers!.json()).toEqual({ status: true });
			expect(
				(
					await database.query(
						'SELECT token FROM "session" WHERE "userId"=$1',
						[a],
					)
				).rows,
			).toEqual([{ token: aToken }]);
			expect(
				(
					await platform.dispatch(
						request("/revoke-session", { token: bToken }, jar),
					)
				)?.status,
			).toBe(200);
			expect(
				(
					await database.query('SELECT id FROM "session" WHERE token=$1', [
						bToken,
					])
				).rowCount,
			).toBe(1);
			const revoked = await platform.dispatch(
				request("/multi-session/revoke", { sessionToken: aToken }, jar),
			);
			expect(await revoked!.json()).toEqual({ status: true });
			expect(revoked!.headers.getSetCookie().join(" ")).toContain(
				sessionCookie(cookieName, bToken),
			);
			expect(
				(
					await database.query('SELECT id FROM "session" WHERE "userId"=$1', [
						a,
					])
				).rowCount,
			).toBe(0);
			const logout = await platform.dispatch(request("/sign-out", {}, jar));
			expect(logout?.status).toBe(200);
			expect(
				(
					await database.query('SELECT id FROM "session" WHERE "userId"=$1', [
						b,
					])
				).rowCount,
			).toBe(0);
		});

		it("preserves platform status, error, session field and password verification contracts", async () => {
			for (const [path, body, jar] of [
				["/ok", undefined, undefined],
				["/error?error=BAD&error_description=Sign+in", undefined, undefined],
				["/verify-password", { password: "not-a-fixture-password" }, cookie],
				["/update-session", { description: "new" }, cookie],
				["/update-session", { activeOrganizationId: "other-org" }, cookie],
				["/update-session", {}, undefined],
			] as const) {
				const previous = await native.handler(request(path, body, jar));
				const next = await platform.dispatch(request(path, body, jar));
				expect(next?.status, path).toBe(previous.status);
				expect(next!.headers.get("location")).toBe(
					previous.headers.get("location"),
				);
				if (previous.headers.get("content-type")?.includes("json"))
					expect(await next!.json(), path).toEqual(await previous.json());
			}
		});

		it("checks browser write origins and accepts the installed same-origin referrer and null-origin form transports", async () => {
			// The historical fixture defaults to skipping origin checks under Vitest.
			const context = await native.$context;
			const previous = context.skipOriginCheck;
			context.skipOriginCheck = false;
			try {
				for (const mode of ["missing", "foreign", "referer", "form"] as const) {
					const req = request("/update-session", {}, cookie);
					req.headers.delete("origin");
					if (mode === "foreign")
						req.headers.set("origin", "https://foreign.fixture.example");
					if (mode === "referer")
						req.headers.set("referer", issuer + "/account/security");
					if (mode === "form") {
						req.headers.set("origin", "null");
						req.headers.set("sec-fetch-site", "same-origin");
					}
					const expected = await native.handler(req.clone() as Request);
					const actual = await platform.dispatch(req);
					expect(actual?.status, mode).toBe(expected.status);
					expect(await actual!.json(), mode).toEqual(await expected.json());
				}
			} finally {
				context.skipOriginCheck = previous;
			}
		});

		it("recognizes the registered public platform routes on the first-party issuer", async () => {
			const missing: string[] = [];
			const disabled = new Set([
				"/token",
				"/two-factor/send-otp",
				"/two-factor/verify-otp",
				"/reference",
			]);
			for (const endpoint of Object.values(native.api)) {
				const path = Reflect.get(endpoint, "path");
				const params = Reflect.get(endpoint, "options");
				if (
					typeof path !== "string" ||
					(params &&
						"metadata" in params &&
						Reflect.get(params.metadata, "SERVER_ONLY")) ||
					disabled.has(path)
				)
					continue;
				const sample = path.replace(/:([A-Za-z_]+)/g, "fixture");
				for (const method of Array.isArray(params.method)
					? params.method
					: [params.method]) {
					const classify = () =>
						new Request(endpointBase + sample, {
							method,
							headers: {
								"content-type": "application/json",
								origin: issuer,
								"x-real-ip": "192.0.2.245",
							},
							...(method === "GET" ? {} : { body: "{}" }),
						});
					const req = classify();
					const result =
						(await platform.dispatchDevice(req))?.response ??
						(await platform.dispatch(req));
					if (!result || result.status === 404 || result.status === 501) {
						const expected = await native.handler(classify());
						if (expected.status !== 404)
							missing.push(method + " " + path + " (" + expected.status + ")");
					}
				}
			}
			expect(missing).toEqual([]);
		});

		it("validates Google One Tap and direct ID tokens before binding the provider subject and issuing a session", async () => {
			const pair = await generateKeyPair("RS256");
			const kid = "one-tap-fixture-key";
			const jwk = {
				...(await exportJWK(pair.publicKey)),
				kid,
				alg: "RS256",
				use: "sig",
			};
			const subject = randomUUID();
			const email = subject + "@fixture.example";
			const credential = (audience: string) =>
				new SignJWT({
					email,
					email_verified: true,
					name: "Direct account",
					nonce: "native-nonce",
				})
					.setProtectedHeader({ alg: "RS256", kid })
					.setIssuer("https://accounts.google.com")
					.setAudience(audience)
					.setSubject(subject)
					.setIssuedAt()
					.setExpirationTime("5m")
					.sign(pair.privateKey);
			const good = await credential(googleClient);
			vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
				expect(new Request(input).url).toBe(
					"https://www.googleapis.com/oauth2/v3/certs",
				);
				return Response.json({ keys: [jwk] });
			});
			const call = (path: string, body: Record<string, unknown>) => {
				const req = request(path, body);
				req.headers.set("origin", issuer);
				req.headers.set("x-real-ip", "192.0.2.35");
				return platform.dispatch(req);
			};
			try {
				expect(
					(
						await call("/one-tap/callback", {
							idToken: await credential("unrelated-client"),
						})
					)?.status,
				).toBe(400);
				expect(
					(
						await call("/sign-in/social", {
							provider: "google",
							idToken: { token: good, nonce: "different" },
						})
					)?.status,
				).toBe(401);
				const oneTap = await call("/one-tap/callback", {
					idToken: good,
					callbackURL: "/account",
				});
				expect(oneTap?.status).toBe(200);
				const first = (await oneTap!.json()) as {
					user: { id: string; email: string };
					token: string;
				};
				expect(first.user.email).toBe(email);
				expect(first.token).toBeTruthy();
				expect(
					oneTap!.headers
						.getSetCookie()
						.some((v) => v.startsWith(cookieName + "=")),
				).toBe(true);
				const direct = await call("/sign-in/social", {
					provider: "google",
					idToken: { token: good, nonce: "native-nonce" },
				});
				expect(await direct!.json()).toMatchObject({
					redirect: false,
					user: { id: first.user.id },
				});
				expect(
					(
						await database.query(
							'SELECT count(*)::int AS n FROM "account" WHERE "providerId"=$1 AND "accountId"=$2',
							["google", subject],
						)
					).rows[0].n,
				).toBe(1);
			} finally {
				vi.unstubAllGlobals();
			}
		});

		it("binds platform server-only operations and issuer discovery to the same installed account", async () => {
			const engine = await platform.authEngine();
			const headers = new Headers({ cookie });
			const principal = await engine.readPrincipal(headers);
			expect(principal?.user.id).toBe(user);
			expect(await engine.readPrincipal(new Headers())).toBeNull();
			const discovery = await engine.readIssuerMetadata("openid");
			expect(await discovery.json()).toMatchObject({
				issuer,
				token_endpoint: endpointBase + "/oauth2/token",
			});
			const session = await engine.readSession(
				request("/get-session?disableRefresh=true", undefined, cookie),
			);
			expect(await session.json()).toMatchObject({
				user: { id: user },
				session: { id: principal!.session.id },
			});
			expect(
				(
					await engine.listAccountSessions(
						request("/account/sessions", undefined, cookie),
					)
				).status,
			).toBe(200);
			const denied = await engine.issueOneTimeToken!(
				new Headers({ origin: issuer, cookie }),
			);
			expect(denied.status).toBe(403);
			const transfer = await engine.issueOneTimeToken!(headers);
			expect(transfer.status).toBe(200);
			const { token } = (await transfer.json()) as { token: string };
			const verified = await engine.dispatch(
				request("/one-time-token/verify", { token }),
			);
			expect(verified.status).toBe(200);
			expect(await verified.json()).toMatchObject({
				user: { id: user },
				session: { id: principal!.session.id },
			});
			expect(
				(await engine.dispatch(request("/one-time-token/verify", { token })))
					.status,
			).toBe(400);
			expect(
				(await engine.readDirectory("serviceDirectoryUsers", headers, {}))
					.status,
			).toBe(404);
			expect(
				(
					await engine.dispatch(
						request("/service-directory/users", undefined, cookie),
					)
				).status,
			).toBe(404);
		});

		it("manages OAuth clients under the existing admin, callback and signed prelogin contracts", async () => {
			const endpoint = randomUUID();
			await database.query(
				`INSERT INTO "allauthWebhookEndpoint"(id,url,"eventTypes","encryptedSecret") VALUES ($1,'https://fixture.example/hook','["oauth2.*"]','synthetic')`,
				[endpoint],
			);
			const admin = randomUUID(),
				token = randomUUID();
			const signed = encodeURIComponent(
				token +
					"." +
					createHmac("sha256", secret).update(token).digest("base64"),
			);
			const authCookie = cookieName + "=" + signed;
			await database.query(
				'INSERT INTO "user" (id,name,email,"emailVerified",role) VALUES ($1,$1,$2,true,$3)',
				[admin, admin + "@fixture.example", "admin"],
			);
			await database.query(
				`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$1,$2,now()+interval '7 days',now())`,
				[token, admin],
			);
			const denied = await platform.dispatch(
				request("/oauth2/get-clients", undefined, cookie),
			);
			expect(denied?.status).toBe(401);
			const schemaPath = "/open-api/generate-schema";
			expect(
				(await platform.dispatch(request(schemaPath, undefined, cookie)))
					?.status,
			).toBe(403);
			const oldSchema = (await (
				await native.handler(request(schemaPath, undefined, authCookie))
			).json()) as { paths: Record<string, unknown> };
			const adminSchema = await platform.dispatch(
				request(schemaPath, undefined, authCookie),
			);
			expect(adminSchema?.status).toBe(200);
			const schema = (await adminSchema!.json()) as {
				paths: Record<string, unknown>;
			};
			expect(Object.keys(schema.paths).sort()).toEqual(
				[
					...Object.keys(oldSchema.paths),
					"/phone-number/status",
					"/phone-number/remove",
					"/phone-number/send-otp",
					"/phone-number/verify",
					"/sign-in/phone-number",
				].sort(),
			);
			expect(schema).toMatchObject({
				info: { title: "AllAuth" },
				servers: [{ url: endpointBase }],
			});
			const invalid = await platform.dispatch(
				request(
					"/oauth2/create-client",
					{ redirect_uris: ["https://rp.fixture.example/#test"] },
					authCookie,
				),
			);
			expect(invalid?.status).toBe(400);
			const created = await platform.dispatch(
				request(
					"/oauth2/create-client",
					{
						client_name: "Platform client",
						redirect_uris: ["https://rp.fixture.example/callback"],
					},
					authCookie,
				),
			);
			expect(created?.status).toBe(201);
			const value = (await created!.json()) as {
				client_id: string;
				client_secret: string;
			};
			const id = value.client_id;
			const creation = await database.query(
				`SELECT d."eventType",e."actorId",e.metadata FROM "allauthWebhookDelivery" d JOIN "allauthEvent" e ON e.id=d."eventId" WHERE d."endpointId"=$1 AND e."targetId"=$2`,
				[endpoint, id],
			);
			expect(creation.rows).toEqual([
				{
					eventType: "oauth2.create-client",
					actorId: admin,
					metadata: { path: "/oauth2/create-client" },
				},
			]);
			await database.query(
				`UPDATE "oauthClient" SET metadata=to_jsonb($2::text) WHERE "clientId"=$1`,
				[
					id,
					JSON.stringify({
						historicalExtension: "survives",
						client_secret: "never-public",
					}),
				],
			);
			const privatePath = "/oauth2/get-client?client_id=" + id;
			const prior = await native.handler(
				request(privatePath, undefined, authCookie),
			);
			const current = await platform.dispatch(
				request(privatePath, undefined, authCookie),
			);
			expect(await current!.json()).toEqual(await prior.json());
			const query = signProjectIssuerQuery(
				new URLSearchParams({ client_id: id, response_type: "code" }),
				secret,
			);
			const prelogin = await platform.dispatch(
				request("/oauth2/public-client-prelogin", {
					client_id: id,
					oauth_query: query.toString(),
				}),
			);
			expect(await prelogin!.json()).toMatchObject({
				client_id: id,
				client_name: "Platform client",
			});
			expect(
				(
					await platform.dispatch(
						request("/oauth2/public-client-prelogin", {
							client_id: id,
							oauth_query: "invalid",
						}),
					)
				)?.status,
			).toBe(401);
			const rotated = await platform.dispatch(
				request("/oauth2/client/rotate-secret", { client_id: id }, authCookie),
			);
			const rotatedBody = (await rotated!.json()) as {
				client_secret: string;
				historicalExtension: string;
			};
			expect(rotatedBody.client_secret).not.toBe(value.client_secret);
			expect(rotatedBody.historicalExtension).toBe("survives");
			expect(
				(
					await platform.dispatch(
						request("/admin/oauth2/resources", undefined, authCookie),
					)
				)?.status,
			).toBe(404);
			expect(
				(
					await platform.dispatch(
						request(
							"/oauth2/register",
							{ redirect_uris: ["https://rp.fixture.example/callback"] },
							authCookie,
						),
					)
				)?.status,
			).toBe(403);
			expect(
				(
					await platform.dispatch(
						request("/oauth2/delete-client", { client_id: id }, authCookie),
					)
				)?.status,
			).toBe(200);
			expect(
				(
					await database.query(
						'SELECT id FROM "oauthClient" WHERE "clientId"=$1',
						[id],
					)
				).rowCount,
			).toBe(0);
		});

		async function register(clientId: string) {
			await database.query(
				`INSERT INTO public."oauthClient" (id,"clientId","redirectUris","grantTypes","tokenEndpointAuthMethod",scopes,"applicationType")
			 VALUES ($1,$2,'[]',$3,'none','["openid"]','native')`,
				[randomUUID(), clientId, JSON.stringify([projectDeviceGrantType])],
			);
		}

		async function dispatch(incoming: Request, kind: "native" | "oauth") {
			const selected = await routePlatformIssuerDevice(database, incoming);
			expect(selected?.kind).toBe(kind);
			if (selected?.kind === "native") {
				const result = await platform.dispatchDevice(selected.request);
				if (result) return result.response;
			}
			if (selected?.kind === "oauth") {
				const response = await owned(
					selected.path,
					selected.request,
					selected.prepared,
				);
				if (response) return response;
			}
			throw new Error("Device request was not dispatched.");
		}

		async function deviceRow(deviceCode: string) {
			const {
				rows: [row],
			} = await database.query(
				`SELECT "oauthClientId","userId",status,"lastPolledAt" FROM public."deviceCode" WHERE "deviceCode"=$1`,
				[deviceCode],
			);
			return row;
		}

		it("lists and revokes sessions from an existing platform browser cookie", async () => {
			const target = randomUUID();
			const otherUser = randomUUID();
			const foreignSession = randomUUID();
			await database.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified") VALUES ($1,$2,$3,true)',
				[otherUser, "Other account", `${otherUser}@fixture.example`],
			);
			await database.query(
				`INSERT INTO public."session" (id, token, "userId", "expiresAt", "updatedAt")
				VALUES ($1,$2,$3,now()+interval '1 hour',now()), ($4,$5,$6,now()+interval '1 hour',now())`,
				[target, randomUUID(), user, foreignSession, randomUUID(), otherUser],
			);
			const listed = await platform.dispatch(
				request("/account/sessions", undefined, cookie),
			);
			expect(listed?.status).toBe(200);
			const list = (await listed!.json()) as {
				sessions: Record<string, unknown>[];
				currentSessionId: string;
			};
			expect(list.sessions.map((item) => item.id)).toContain(target);
			expect(list.sessions.map((item) => item.id)).not.toContain(
				foreignSession,
			);
			expect(list.sessions.every((item) => !Object.hasOwn(item, "token"))).toBe(
				true,
			);
			const rejected = await platform.dispatch(
				request("/account/sessions/revoke", { id: foreignSession }, cookie),
			);
			expect(rejected?.status).toBe(404);
			const revoked = await platform.dispatch(
				request("/account/sessions/revoke", { id: target }, cookie),
			);
			expect(revoked?.status).toBe(200);
			expect(
				await native.api.getSession({ headers: new Headers({ cookie }) }),
			).toMatchObject({ user: { id: user } });
			const { rows } = await database.query(
				'SELECT id FROM public."session" WHERE id=ANY($1::text[])',
				[[target, foreignSession]],
			);
			expect(rows).toEqual([{ id: foreignSession }]);
		});

		it("signs out a session issued by the previous engine", async () => {
			const token = randomUUID();
			const signature = createHmac("sha256", secret)
				.update(token)
				.digest("base64");
			const prior = `${cookieName}=${encodeURIComponent(token + "." + signature)}`;
			await database.query(
				`INSERT INTO public."session" (id, token, "userId", "expiresAt", "updatedAt")
				VALUES ($1,$2,$3,now()+interval '1 hour',now())`,
				[randomUUID(), token, user],
			);
			expect(
				await native.api.getSession({
					headers: new Headers({ cookie: prior }),
				}),
			).toMatchObject({ user: { id: user } });
			const response = await platform.dispatch(request("/sign-out", {}, prior));
			expect(await response?.json()).toEqual({ success: true });
			expect(response?.headers.getSetCookie()).toEqual(
				expect.arrayContaining([
					expect.stringMatching(/session_token=;.*Max-Age=0/),
				]),
			);
			expect(
				await native.api.getSession({
					headers: new Headers({ cookie: prior }),
				}),
			).toBeNull();
			expect(
				await native.api.getSession({ headers: new Headers({ cookie }) }),
			).toMatchObject({ user: { id: user } });
		});

		it("reuses a linked Google account and issues a native-readable platform session", async () => {
			const account = randomUUID();
			const subject = "previously-linked-google-account";
			await database.query(
				`INSERT INTO public."account" (id,"accountId","providerId","userId","updatedAt") VALUES ($1,$2,'google',$3,now())`,
				[account, subject, user],
			);
			const redirect = "https://connected-app.fixture.example/callback";
			const clientId = randomUUID();
			await database.query(
				`INSERT INTO public."oauthClient" (id,"clientId","redirectUris","grantTypes","responseTypes","skipConsent","tokenEndpointAuthMethod",scopes,"applicationType")
				VALUES ($1,$2,$3,'["authorization_code"]','["code"]',true,'none','["openid"]','web')`,
				[randomUUID(), clientId, JSON.stringify([redirect])],
			);
			const appQuery = signProjectIssuerQuery(
				new URLSearchParams({
					client_id: clientId,
					redirect_uri: redirect,
					response_type: "code",
					scope: "openid",
					state: "fixture-connected-app-state",
					code_challenge: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					code_challenge_method: "S256",
					prompt: "login",
					max_age: "0",
				}),
				secret,
			);
			const startRequest = request("/sign-in/social", {
				provider: "google",
				callbackURL: `${issuer}/oauth2/continue?${appQuery}`,
				oauth_query: appQuery.toString(),
				disableRedirect: true,
			});
			startRequest.headers.set("origin", issuer);
			const started = await platform.dispatch(startRequest);
			expect(started?.status).toBe(200);
			const { url } = (await started!.json()) as { url: string };
			const authz = new URL(url);
			expect(authz.origin).toBe("https://accounts.google.com");
			expect(authz.searchParams.get("redirect_uri")).toBe(
				`${endpointBase}/callback/google`,
			);
			expect(authz.searchParams.get("code_challenge_method")).toBe("S256");
			const pair = await generateKeyPair("RS256");
			const kid = "fixture-google-key";
			const jwk = {
				...(await exportJWK(pair.publicKey)),
				kid,
				alg: "RS256",
				use: "sig",
			};
			const idToken = await new SignJWT({
				email: `${user}@fixture.example`,
				email_verified: true,
				name: "Fixture",
				nonce: authz.searchParams.get("nonce"),
			})
				.setProtectedHeader({ alg: "RS256", kid })
				.setIssuer("accounts.google.com")
				.setAudience(googleClient)
				.setSubject(subject)
				.setIssuedAt()
				.setExpirationTime("5m")
				.sign(pair.privateKey);
			vi.stubGlobal(
				"fetch",
				async (input: RequestInfo | URL, init?: RequestInit) => {
					const outgoing = new Request(input, init);
					if (outgoing.url === "https://www.googleapis.com/oauth2/v3/certs")
						return Response.json({ keys: [jwk] });
					expect(outgoing.url).toBe("https://oauth2.googleapis.com/token");
					return Response.json({
						access_token: "fixture-access-token",
						token_type: "Bearer",
						expires_in: 300,
						id_token: idToken,
					});
				},
			);
			try {
				const query = new URLSearchParams({
					state: authz.searchParams.get("state")!,
					code: "fixture-code",
				});
				const callbacks = started!.headers
					.getSetCookie()
					.map((value) => value.split(";")[0])
					.join("; ");
				const providerCallback = request(
					`/callback/google?${query}`,
					undefined,
					callbacks,
				);
				providerCallback.headers.set("sec-fetch-mode", "navigate");
				const returnTime = Date.now() + 75_000;
				vi.spyOn(Date, "now").mockReturnValue(returnTime);
				const returned = await platform.dispatch(providerCallback);
				expect(returned?.status).toBe(302);
				const location = new URL(returned!.headers.get("location")!, issuer);
				expect(location.origin + location.pathname).toBe(redirect);
				expect(location.searchParams.get("state")).toBe(
					"fixture-connected-app-state",
				);
				expect(location.searchParams.get("code")).toBeTruthy();
				const sessionCookie = returned?.headers
					.getSetCookie()
					.find((value) => value.startsWith(`${cookieName}=`))
					?.split(";")[0];
				expect(sessionCookie).toBeDefined();
				const session = await native.api.getSession({
					headers: new Headers({ cookie: sessionCookie! }),
				});
				expect(session?.user.id).toBe(user);
				const priorSession = await native.api.getSession({
					headers: new Headers({ cookie }),
				});
				expect(priorSession?.user.id).toBe(user);
				const { rows } = await database.query(
					`SELECT id,"accountId" FROM public."account" WHERE "providerId"='google' AND "userId"=$1`,
					[user],
				);
				expect(rows).toEqual([{ id: account, accountId: subject }]);
			} finally {
				vi.unstubAllGlobals();
				vi.restoreAllMocks();
			}
		});

		it("consumes a browser-bound Google callback issued before the writer migration", async () => {
			const start = request("/sign-in/social", {
				provider: "google",
				disableRedirect: true,
			});
			start.headers.set("origin", issuer);
			const legacy = await native.handler(start);
			expect(legacy.status).toBe(200);
			const { url } = (await legacy.json()) as { url: string };
			const state = new URL(url).searchParams.get("state");
			expect(state).toHaveLength(32);
			const cookies = legacy.headers
				.getSetCookie()
				.map((value) => value.split(";")[0])
				.join("; ");
			const callback = request(
				`/callback/google?${new URLSearchParams({ state: state!, error: "access_denied" })}`,
				undefined,
				cookies,
			);
			const cancelled = await platform.dispatch(callback);
			expect(cancelled?.status).toBe(302);
			expect(
				new URL(cancelled!.headers.get("location")!, issuer).searchParams.get(
					"error",
				),
			).toBe("access_denied");
		});

		it("completes platform OIDC for an existing enterprise account", async () => {
			const provider = "platform-enterprise-fixture";
			const upstream = "https://enterprise-idp.fixture.example";
			const client = "fixture-enterprise-client";
			const subject = "existing-enterprise-subject";
			const account = randomUUID();
			const callback = `${endpointBase}/sso/callback/${provider}`;
			const target = `${issuer}/account?from=enterprise`;
			await database.query(
				`INSERT INTO public."ssoProvider" (id,"providerId",issuer,"oidcConfig","userId",domain,"domainVerified")
				VALUES ($1,$2,$3,$4,$5,'fixture.example',true)`,
				[
					randomUUID(),
					provider,
					upstream,
					JSON.stringify({
						issuer: upstream,
						clientId: client,
						clientSecret: "synthetic-enterprise-secret",
						authorizationEndpoint: upstream + "/authorize",
						tokenEndpoint: upstream + "/token",
						jwksEndpoint: upstream + "/jwks",
						tokenEndpointAuthentication: "client_secret_post",
						pkce: true,
					}),
					user,
				],
			);
			await database.query(
				'INSERT INTO public."account" (id,"accountId","providerId","userId","updatedAt") VALUES ($1,$2,$3,$4,now())',
				[account, subject, provider, user],
			);
			const input = request("/sign-in/sso", {
				providerId: provider,
				providerType: "oidc",
				callbackURL: target,
			});
			input.headers.set("origin", issuer);
			const started = await platform.dispatch(input);
			expect(started?.status).toBe(200);
			const { url } = (await started!.json()) as { url: string };
			const authorization = new URL(url);
			expect(authorization.searchParams.get("redirect_uri")).toBe(callback);
			const keys = await generateKeyPair("RS256");
			const kid = "enterprise-fixture";
			const jwk = { ...(await exportJWK(keys.publicKey)), kid, alg: "RS256" };
			const token = await new SignJWT({
				email: `${user}@fixture.example`,
				email_verified: true,
				name: "Enterprise Fixture",
				nonce: authorization.searchParams.get("nonce"),
			})
				.setProtectedHeader({ alg: "RS256", kid })
				.setSubject(subject)
				.setIssuer(upstream)
				.setAudience(client)
				.setIssuedAt()
				.setExpirationTime("5m")
				.sign(keys.privateKey);
			enterpriseNetwork.mockImplementation(
				async (input: RequestInfo | URL, init?: RequestInit) => {
					const outgoing = new Request(input, init);
					if (outgoing.url === upstream + "/jwks")
						return Response.json({ keys: [jwk] });
					expect(outgoing.url).toBe(upstream + "/token");
					return Response.json({
						access_token: "fixture-enterprise-access",
						token_type: "Bearer",
						id_token: token,
					});
				},
			);
			try {
				const query = new URLSearchParams({
					state: authorization.searchParams.get("state")!,
					code: "fixture-oidc-code",
				});
				const challenge = started!.headers
					.getSetCookie()
					.map((value) => value.split(";")[0])
					.join("; ");
				const response = await platform.dispatch(
					request(`/sso/callback/${provider}?${query}`, undefined, challenge),
				);
				expect(response?.headers.get("location")).toBe(target);
				const session = response?.headers
					.getSetCookie()
					.find((value) => value.startsWith(cookieName + "="));
				expect(
					await native.api.getSession({
						headers: new Headers({ cookie: session!.split(";")[0]! }),
					}),
				).toMatchObject({ user: { id: user } });
				const { rows } = await database.query(
					'SELECT id FROM public."account" WHERE "providerId"=$1 AND "accountId"=$2',
					[provider, subject],
				);
				expect(rows).toEqual([{ id: account }]);
			} finally {
				enterpriseNetwork.mockReset();
			}
		});

		it("redeems a legacy standalone MCP code through AllAuth and preserves the native session handoff", async () => {
			const form = new URLSearchParams([
				["client_id", ""],
				["client_id", MCP_DEVICE_CLIENT_ID],
			]);
			const code = await native.handler(request("/device/code", form));
			expect(code.status).toBe(200);
			const issued = (await code.json()) as {
				device_code: string;
				user_code: string;
			};
			expect(issued).toMatchObject({
				verification_uri: `${issuer}/device`,
				expires_in: 600,
				interval: 5,
			});
			expect(await deviceRow(issued.device_code)).toMatchObject({
				oauthClientId: null,
				userId: null,
				status: "pending",
			});
			const review = await dispatch(
				request(`/device?user_code=${issued.user_code}`, undefined, cookie),
				"native",
			);
			expect(review.status).toBe(200);
			const approve = await dispatch(
				request("/device/approve", { userCode: issued.user_code }, cookie),
				"native",
			);
			expect(approve.status).toBe(200);
			const poll = request("/device/token", {
				client_id: MCP_DEVICE_CLIENT_ID,
				device_code: issued.device_code,
				grant_type: projectDeviceGrantType,
			});
			expect(platformIssuerDevicePath(poll)).toBeUndefined();
			const token = await dispatch(poll, "native");
			expect(token.status).toBe(200);
			expect(token.headers.get("cache-control")).toBe("no-store");
			const issuedCookie = token.headers
				.getSetCookie()
				.find((value) => value.startsWith(`${cookieName}=`));
			expect(issuedCookie).toBeDefined();
			const session = await native.handler(
				request("/get-session", undefined, issuedCookie?.split(";", 1)[0]),
			);
			expect(await session.json()).toMatchObject({ user: { id: user } });
			expect(await deviceRow(issued.device_code)).toBeUndefined();
		});

		it.each([
			"totp",
			"backup",
		] as const)("completes an in-flight platform challenge with the existing %s enrollment", async (method) => {
			const mfaUser = randomUUID();
			const browserToken = randomUUID();
			const proof = createHmac("sha256", secret)
				.update(browserToken)
				.digest("base64");
			const browserCookie = `${cookieName}=${encodeURIComponent(`${browserToken}.${proof}`)}`;
			await database.query(
				`INSERT INTO "user" (id,name,email,"emailVerified","twoFactorEnabled") VALUES ($1,'MFA Fixture',$2,true,true)`,
				[mfaUser, `${mfaUser}@fixture.example`],
			);
			await database.query(
				`INSERT INTO "session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$2,$3,now()+interval '1 hour',now())`,
				[randomUUID(), browserToken, mfaUser],
			);
			const otpSecret = "synthetic-mcp-device-totp-fixture";
			const recoveryCode = "synthetic-recovery-code";
			await database.query(
				`INSERT INTO "twoFactor" (id,secret,"backupCodes","userId",verified) VALUES ($1,$2,$3,$4,true)`,
				[
					randomUUID(),
					await symmetricEncrypt({ key: secret, data: otpSecret }),
					await symmetricEncrypt({
						key: secret,
						data: JSON.stringify([recoveryCode]),
					}),
					mfaUser,
				],
			);
			const issued = (await (
				await dispatch(
					request("/device/code", { client_id: MCP_DEVICE_CLIENT_ID }),
					"native",
				)
			).json()) as { device_code: string; user_code: string };
			expect(
				(
					await dispatch(
						request(
							`/device?user_code=${issued.user_code}`,
							undefined,
							browserCookie,
						),
						"native",
					)
				).status,
			).toBe(200);
			expect(
				(
					await dispatch(
						request(
							"/device/approve",
							{ userCode: issued.user_code },
							browserCookie,
						),
						"native",
					)
				).status,
			).toBe(200);
			const grant = {
				client_id: MCP_DEVICE_CLIENT_ID,
				device_code: issued.device_code,
				grant_type: projectDeviceGrantType,
			};
			const challenge =
				method === "totp"
					? await dispatch(request("/device/token", grant), "native")
					: await native.handler(request("/device/token", grant));
			expect(challenge.status).toBe(200);
			expect(await challenge.json()).toMatchObject({
				twoFactorRedirect: true,
				twoFactorMethods: ["totp"],
			});
			const pending = challenge.headers.getSetCookie();
			const factorCookie = pending.find((cookie) =>
				cookie.startsWith("__Secure-better-auth.two_factor="),
			);
			expect(factorCookie).toBeDefined();
			const sessionCount = await database.query(
				'SELECT 1 FROM "session" WHERE "userId"=$1',
				[mfaUser],
			);
			expect(sessionCount.rowCount).toBe(1);
			const verification = await platform.dispatch(
				request(
					method === "totp"
						? "/two-factor/verify-totp"
						: "/two-factor/verify-backup-code",
					{
						code:
							method === "backup"
								? recoveryCode
								: (
										await native.api.generateTOTP({
											body: { secret: otpSecret },
										})
									).code,
					},
					factorCookie?.split(";", 1)[0],
				),
			);
			expect(await verification?.json()).toMatchObject({
				user: { id: mfaUser },
			});
			expect(
				verification?.headers
					.getSetCookie()
					.some((value) => value.startsWith(`${cookieName}=`)),
			).toBe(true);
			const usedAgain = await platform.dispatch(
				request(
					method === "totp"
						? "/two-factor/verify-totp"
						: "/two-factor/verify-backup-code",
					{ code: recoveryCode },
					factorCookie?.split(";", 1)[0],
				),
			);
			expect(usedAgain?.status).toBe(401);
		});

		it("authenticates an existing platform password and issues a session readable by both engines", async () => {
			const email = `password-${randomUUID()}@fixture.example`;
			const password = "synthetic-platform-password";
			const account = await native.api.signUpEmail({
				headers: new Headers({ "x-real-ip": "192.0.2.44", origin: issuer }),
				body: { email, password, name: "Password Fixture" },
			});
			await database.query(
				'UPDATE "user" SET "emailVerified"=true, username=$2 WHERE id=$1',
				[account.user.id, "platform_fixture"],
			);
			for (const [path, identity] of [
				["/sign-in/email", { email }],
				["/sign-in/username", { username: "platform_fixture" }],
			] as const) {
				const response = await platform.dispatch(
					request(path, { ...identity, password, rememberMe: false }),
				);
				expect(response?.status).toBe(200);
				expect(await response?.json()).toMatchObject({
					user: { id: account.user.id },
				});
				const session = response?.headers
					.getSetCookie()
					.find((value) => value.startsWith(`${cookieName}=`));
				expect(session).toBeDefined();
				expect(session).not.toMatch(/Max-Age=/i);
				const headers = new Headers({ cookie: session!.split(";", 1)[0]! });
				expect(
					await createPlatformIssuerSessionReader(env)(headers, database),
				).toMatchObject({ user: { id: account.user.id } });
				expect(await native.api.getSession({ headers })).toMatchObject({
					user: { id: account.user.id },
				});
			}
			await database.query(
				'UPDATE "user" SET "directoryDisabled"=true WHERE id=$1',
				[account.user.id],
			);
			const denied = await platform.dispatch(
				request("/sign-in/email", { email, password }),
			);
			expect(denied?.status).toBe(401);
			expect(denied?.headers.getSetCookie()).toEqual([]);
		});

		it.each([
			"legacy",
			"allauth",
		] as const)("resumes a connected app after a %s in-app MFA handoff", async (writer) => {
			const actor = randomUUID();
			const clientId = randomUUID();
			const app = "https://app.fixture.example";
			const redirect = `${app}/api/allauth/callback/allauth`;
			const slug = "fixture-app";
			const challenge = "2fa-" + randomBytes(15).toString("base64url");
			const signature = createHmac("sha256", secret)
				.update(challenge)
				.digest("base64");
			const challengeCookie = `__Secure-better-auth.two_factor=${encodeURIComponent(challenge + "." + signature)}`;
			const recoveryCode = "synthetic-app-recovery-code";
			const binding = randomBytes(32).toString("hex");
			await database.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified","twoFactorEnabled") VALUES ($1,$2,$3,true,true)',
				[actor, "Broker MFA Fixture", `${actor}@fixture.example`],
			);
			await database.query(
				'INSERT INTO public."twoFactor" (id,secret,"backupCodes","userId",verified) VALUES ($1,$2,$3,$4,true)',
				[
					randomUUID(),
					await symmetricEncrypt({
						key: secret,
						data: "synthetic-app-totp-fixture",
					}),
					await symmetricEncrypt({
						key: secret,
						data: JSON.stringify([recoveryCode]),
					}),
					actor,
				],
			);
			await database.query(
				`INSERT INTO public."verification" (id,identifier,value,"expiresAt")
				VALUES ($1,$2,$3,now()+interval '5 minutes'), ($4,$5,'0',now()+interval '5 minutes')`,
				[
					randomUUID(),
					challenge,
					actor,
					randomUUID(),
					`2fa-attempts-${challenge}`,
				],
			);
			await database.query(
				`INSERT INTO public."oauthClient" (id,"clientId","redirectUris","grantTypes","responseTypes","skipConsent","tokenEndpointAuthMethod",scopes,"applicationType",metadata)
				VALUES ($1,$2,$3,'["authorization_code"]','["code"]',true,'none','["openid"]','web',$4)`,
				[
					randomUUID(),
					clientId,
					JSON.stringify([redirect]),
					JSON.stringify({
						allauthProjectBroker: slug,
						allauthWorkspaceId: randomUUID(),
					}),
				],
			);
			const query = signProjectIssuerQuery(
				new URLSearchParams({
					client_id: clientId,
					redirect_uri: redirect,
					response_type: "code",
					scope: "openid",
					state: "fixture-app-state",
					code_challenge: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					code_challenge_method: "S256",
					allauth_mfa: "app-v1",
					allauth_mfa_binding: createHash("sha256")
						.update(binding)
						.digest("hex"),
				}),
				secret,
			);
			const headers = new Headers({
				cookie: challengeCookie,
				"x-real-ip": "192.0.2.114",
			});
			const handoff =
				writer === "allauth"
					? await platform.brokerMfa.browserHandoff(headers, query.toString())
					: await native.api.brokerTwoFactorBrowserHandoff({
							headers,
							query: { oauth_query: query.toString() },
						});
			expect(handoff.url).toBeTruthy();
			const ticket = new URL(handoff.url!).searchParams.get("ticket")!;
			const result = await platform.brokerMfa.verify(
				{ clientId, slug, origin: app },
				{ ticket, binding, code: recoveryCode, method: "backup" },
				headers,
			);
			const completed = await platform.brokerMfa.complete(
				new Request(result.url, { headers }),
			);
			expect(completed.status).toBe(302);
			const destination = new URL(completed.headers.get("location")!);
			expect(destination.origin + destination.pathname).toBe(redirect);
			expect(destination.searchParams.get("state")).toBe("fixture-app-state");
			expect(destination.searchParams.get("code")).toBeTruthy();
			const session = completed.headers
				.getSetCookie()
				.find((value) => value.startsWith(cookieName + "="));
			expect(
				await native.api.getSession({
					headers: new Headers({ cookie: session!.split(";")[0]! }),
				}),
			).toMatchObject({ user: { id: actor } });
			await expect(
				platform.brokerMfa.complete(new Request(result.url, { headers })),
			).rejects.toMatchObject({ statusCode: 401 });
		});

		it("enrolls platform MFA through AllAuth and rotates the installed session", async () => {
			const userId = randomUUID();
			const sessionId = randomUUID();
			const token = randomUUID();
			const signature = createHmac("sha256", secret)
				.update(token)
				.digest("base64");
			const current = `${cookieName}=${encodeURIComponent(`${token}.${signature}`)}`;
			await database.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified") VALUES ($1,$2,$3,true)',
				[userId, "Enrollment Fixture", `${userId}@fixture.example`],
			);
			await database.query(
				`INSERT INTO public."session" (id,token,"userId","expiresAt","updatedAt","activeOrganizationId") VALUES
				 ($1,$2,$3,now()+interval '1 hour',now(),'fixture-org')`,
				[sessionId, token, userId],
			);
			const setup = await platform.dispatch(
				request("/two-factor/enable", {}, current),
			);
			expect(setup?.status).toBe(200);
			expect(await setup?.json()).toMatchObject({
				method: "totp",
				backupCodes: expect.any(Array),
			});
			const {
				rows: [enrollment],
			} = await database.query<{ secret: string }>(
				'SELECT secret FROM public."twoFactor" WHERE "userId"=$1',
				[userId],
			);
			const factor = await symmetricDecrypt({
				key: secret,
				data: enrollment!.secret,
			});
			const { code } = await native.api.generateTOTP({
				body: { secret: factor },
			});
			const verified = await platform.dispatch(
				request("/two-factor/verify-totp", { code }, current),
			);
			expect(verified?.status).toBe(200);
			const replacement = verified?.headers
				.getSetCookie()
				.find((cookie) => cookie.startsWith(`${cookieName}=`));
			expect(replacement).toBeDefined();
			expect(
				await native.api.getSession({
					headers: new Headers({ cookie: replacement!.split(";", 1)[0]! }),
				}),
			).toMatchObject({
				user: { id: userId, twoFactorEnabled: true },
				session: { activeOrganizationId: "fixture-org" },
			});
			expect(
				await native.api.getSession({
					headers: new Headers({ cookie: current }),
				}),
			).toBeNull();
		});

		it("accepts an existing platform passkey and a pending native assertion", async () => {
			const userId = randomUUID();
			const token = randomUUID();
			const signature = createHmac("sha256", secret)
				.update(token)
				.digest("base64");
			const current = `${cookieName}=${encodeURIComponent(`${token}.${signature}`)}`;
			await database.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified") VALUES ($1,$2,$3,true)',
				[userId, "Passkey Fixture", `${userId}@fixture.example`],
			);
			await database.query(
				`INSERT INTO public."session" (id,token,"userId","expiresAt","updatedAt") VALUES ($1,$2,$3,now()+interval '1 hour',now())`,
				[randomUUID(), token, userId],
			);
			const virtual = virtualCredential(issuer);
			const options = await platform.dispatch(
				request("/passkey/generate-register-options", undefined, current),
			);
			expect(options?.status).toBe(200);
			const registration = (await options?.json()) as { challenge: string };
			const cookiePair = (response: Response) =>
				response.headers.getSetCookie()[0]!.split(";", 1)[0]!;
			const registered = await native.handler(
				request(
					"/passkey/verify-registration",
					{ response: virtual.registration(registration.challenge) },
					`${current}; ${cookiePair(options!)}`,
				),
			);
			expect(registered.status).toBe(200);
			const authOptions = await native.handler(
				request("/passkey/generate-authenticate-options"),
			);
			const assertion = (await authOptions.json()) as { challenge: string };
			const completed = await platform.dispatch(
				request(
					"/passkey/verify-authentication",
					{ response: virtual.assertion(assertion.challenge, 1) },
					cookiePair(authOptions),
				),
			);
			expect(completed?.status).toBe(200);
			expect(await completed?.json()).toMatchObject({ user: { id: userId } });
			const credential = await database.query(
				'SELECT counter FROM public."passkey" WHERE "credentialID"=$1',
				[virtual.id],
			);
			expect(credential.rows).toEqual([{ counter: 1 }]);
		});

		it("routes a root managed OAuth client to AllAuth and retains the wrong-endpoint response", async () => {
			const clientId = "managed-device-fixture";
			await register(clientId);
			const code = await dispatch(
				request(
					"/device/code",
					new URLSearchParams({ client_id: clientId, scope: "openid" }),
				),
				"oauth",
			);
			expect(code.status).toBe(200);
			const issued = (await code.json()) as {
				device_code: string;
				user_code: string;
			};
			expect(issued).toMatchObject({
				verification_uri: `${issuer}/device`,
				expires_in: 600,
				interval: 5,
			});
			expect(await deviceRow(issued.device_code)).toMatchObject({
				oauthClientId: clientId,
				userId: null,
				status: "pending",
			});
			const display =
				`${issued.user_code.slice(0, 4)}-${issued.user_code.slice(4)}`.toLowerCase();
			const review = await dispatch(
				request(`/device?user_code=${display}`, undefined, cookie),
				"oauth",
			);
			expect(review.status).toBe(200);
			expect(await review.json()).toMatchObject({
				client_id: clientId,
				scope: "openid",
				status: "pending",
			});
			const approve = await dispatch(
				request("/device/approve", { userCode: display }, cookie),
				"oauth",
			);
			expect(approve.status).toBe(200);
			expect(await approve.json()).toEqual({ success: true });
			expect(
				(
					await database.query(
						`SELECT "actorId",metadata FROM "allauthEvent" WHERE type='oauth2.device-approved' AND "userId"=$1 AND "clientId"=$2`,
						[user, clientId],
					)
				).rows,
			).toEqual([{ actorId: user, metadata: { path: "/device/approve" } }]);
			const state = await deviceRow(issued.device_code);
			expect(state).toMatchObject({
				oauthClientId: clientId,
				userId: user,
				status: "approved",
				lastPolledAt: null,
			});
			const wrongEndpoint = await dispatch(
				request("/device/token", {
					client_id: clientId,
					device_code: issued.device_code,
					grant_type: projectDeviceGrantType,
				}),
				"native",
			);
			expect(wrongEndpoint.status).toBe(400);
			expect(await wrongEndpoint.json()).toEqual({
				error: "invalid_grant",
				error_description:
					"This device code must be exchanged at the OAuth token endpoint (/oauth2/token).",
			});
			expect(wrongEndpoint.headers.getSetCookie()).toEqual([]);
			expect(await deviceRow(issued.device_code)).toEqual(state);
			expect(readBody).not.toHaveBeenCalled();
		});

		it("keeps credential attempts and registered exact-ID collisions in OAuth admission", async () => {
			const conflicting = request("/device/code", {
				client_id: MCP_DEVICE_CLIENT_ID,
				client_secret: "fixture-secret",
			});
			expect(
				(await routePlatformIssuerDevice(database, conflicting))?.kind,
			).toBe("oauth");
			const authenticated = request("/device/code", {
				client_id: MCP_DEVICE_CLIENT_ID,
			});
			authenticated.headers.set("authorization", "Basic malformed-fixture");
			expect(
				(await routePlatformIssuerDevice(database, authenticated))?.kind,
			).toBe("oauth");
			const repeated = request(
				"/device/code",
				new URLSearchParams([
					["client_id", MCP_DEVICE_CLIENT_ID],
					["client_id", MCP_DEVICE_CLIENT_ID],
				]),
			);
			const duplicate = await dispatch(repeated, "oauth");
			expect(duplicate.status).toBe(400);
			expect(await duplicate.json()).toMatchObject({
				error: "invalid_request",
			});
			await register(MCP_DEVICE_CLIENT_ID);
			const code = await dispatch(
				request("/device/code", { client_id: MCP_DEVICE_CLIENT_ID }),
				"oauth",
			);
			expect(code.status).toBe(200);
			const issued = (await code.json()) as {
				device_code: string;
				user_code: string;
			};
			expect(await deviceRow(issued.device_code)).toMatchObject({
				oauthClientId: MCP_DEVICE_CLIENT_ID,
				status: "pending",
			});
		});

		it("bounds unread OAuth device bodies without querying routing state", async () => {
			const lookup = { query: vi.fn() };
			const oversized = new Request(`${endpointBase}/device/code`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: new Uint8Array(maximumIssuerFormBytes + 1),
			});
			const selected = await routePlatformIssuerDevice(lookup, oversized);
			expect(selected?.kind).toBe("response");
			if (selected?.kind !== "response")
				throw new Error("Expected request size rejection.");
			expect(selected.response.status).toBe(400);
			expect(await selected.response.json()).toMatchObject({
				error: "invalid_request",
			});
			expect(lookup.query).not.toHaveBeenCalled();
		});
	},
);
