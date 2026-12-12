import type { Pool, PoolClient } from "pg";
import * as z from "zod";
import type { AuthEngine } from "./auth-engine";
import { authPolicyRepository } from "./auth-policy/storage";
import type { AuthEnvironment } from "./configuration";
import {
	authOrigin,
	projectEmailEnvironment,
	setting,
	trustedOrigins,
} from "./configuration";
import { authenticationEmail } from "./email/authentication";
import { emailConfigured, sendAuthEmail } from "./email/send";
import { cookieOnlyFeaturePath } from "./features/helpers";
import { readPlatformIssuerMetadata } from "./issuer-metadata";
import { createPlatformBrokerMfa } from "./platform-broker-mfa";
import { createPlatformCredentials } from "./platform-credentials";
import {
	createPlatformGetSession,
	readPlatformHttpSession,
} from "./platform-get-session";
import { readPlatformIssuerContext } from "./platform-issuer-context";
import {
	platformIssuerDevicePath,
	routePlatformIssuerDevice,
} from "./platform-issuer-device-routing";
import { readPlatformIssuerJwks } from "./platform-issuer-jwks";
import {
	createPlatformIssuerLogout,
	createPlatformSessionRevocation,
} from "./platform-issuer-logout";
import { createPlatformIssuerSessionReader } from "./platform-issuer-session";
import { createPlatformIssuerSigner } from "./platform-issuer-signing";
import { createPlatformIssuerStore } from "./platform-issuer-store";
import { createPlatformManagement } from "./platform-management";
import { createPlatformMcpDeviceToken } from "./platform-mcp-device-token";
import { createPlatformMfaEnrollment } from "./platform-mfa-enrollment";
import { createPlatformPasskeys } from "./platform-passkeys";
import { createPlatformPasswordSignIn } from "./platform-password-sign-in";
import { createPlatformPendingMfa } from "./platform-pending-mfa";
import {
	createPlatformUtilities,
	platformUtilityRoutes,
} from "./platform-protocol-utilities";
import { createPlatformProviderSignIn } from "./platform-provider-sign-in";
import { createPlatformSessionCookies } from "./platform-session-cookies";
import { createPlatformSessionIssuer } from "./platform-session-issuance";
import { createPlatformSessionManagement } from "./platform-session-management";
import { readLegacyProjectKeyring } from "./projects/legacy-project-keyring";
import {
	readLegacyServerSessionBearer,
	readLegacySessionCookie,
} from "./projects/legacy-session-cookie";
import { createOwnedPendingMfa } from "./projects/owned-mfa";
import { createOwnedProjectIssuerAuthorization } from "./projects/owned-project-issuer-authorization";
import { createIssuerClientAuthenticator } from "./projects/owned-project-issuer-client";
import {
	createOwnedProjectIssuerClients,
	issuerClientRoutes,
} from "./projects/owned-project-issuer-clients";
import { createOwnedProjectConsentManagement } from "./projects/owned-project-issuer-consent-management";
import { createOwnedProjectIssuerDevice } from "./projects/owned-project-issuer-device";
import { issuerJSON } from "./projects/owned-project-issuer-http";
import { createOwnedProjectIssuerIntrospection } from "./projects/owned-project-issuer-introspection";
import { createOwnedProjectIssuerToken } from "./projects/owned-project-issuer-token";
import { createOwnedProjectIssuerUserInfo } from "./projects/owned-project-issuer-userinfo";
import { admitOwnedProjectNativeRoute } from "./projects/owned-project-native-admission";
import { localizeAuthError } from "./projects/project-error-localization";
import { timedProjectProtocolStream } from "./projects/project-protocol-body";
import { isNodeRuntime } from "./runtime";

const protocolRoutes = new Map<string, { methods: string[]; max: number }>([
	...Array.from(
		issuerClientRoutes,
		([path, method]): [string, { methods: string[]; max: number }] => [
			path,
			{ methods: [method], max: 100 },
		],
	),
	...platformUtilityRoutes,
	["/oauth2/register", { methods: ["POST"], max: 5 }],
	["/oauth2/authorize", { methods: ["GET", "POST"], max: 30 }],
	["/oauth2/continue", { methods: ["POST"], max: 100 }],
	["/oauth2/consent", { methods: ["POST"], max: 100 }],
	["/oauth2/get-consent", { methods: ["GET"], max: 100 }],
	["/oauth2/get-consents", { methods: ["GET"], max: 100 }],
	["/oauth2/update-consent", { methods: ["POST"], max: 100 }],
	["/oauth2/delete-consent", { methods: ["POST"], max: 100 }],
	["/oauth2/token", { methods: ["POST"], max: 20 }],
	["/oauth2/introspect", { methods: ["POST"], max: 100 }],
	["/oauth2/revoke", { methods: ["POST"], max: 30 }],
	["/oauth2/userinfo", { methods: ["GET", "POST"], max: 60 }],
	["/oauth2/end-session", { methods: ["GET", "POST"], max: 100 }],
	["/oauth2/end-session/confirm", { methods: ["POST"], max: 100 }],
	["/jwks", { methods: ["GET"], max: 100 }],
]);

async function readBrowserBody(
	request: Request,
	limit = 24 * 1024,
): Promise<unknown> {
	if (
		request.headers
			.get("content-type")
			?.split(";", 1)[0]
			?.trim()
			.toLowerCase() !== "application/json"
	)
		return;
	const reader =
		request.body && timedProjectProtocolStream(request.body).stream.getReader();
	if (!reader) return;
	const decoder = new TextDecoder("utf-8", { fatal: true });
	let size = 0;
	let body = "";
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return JSON.parse(body + decoder.decode());
			size += value.byteLength;
			if (size > limit) {
				void reader.cancel().catch(() => {});
				return;
			}
			body += decoder.decode(value, { stream: true });
		}
	} catch {
		return;
	} finally {
		reader.releaseLock();
	}
}

/** Assemble shared OAuth handlers against the installed platform tables and keys. */
export function createPlatformIssuer(database: Pool, env: AuthEnvironment) {
	const issuer = authOrigin(env);
	const endpointBase = `${issuer}/api/auth`;
	const secure = issuer.startsWith("https:");
	const cookiePrefix = `${secure ? "__Secure-" : ""}better-auth.`;
	const { signingSecret, encryptionKeys } = readLegacyProjectKeyring(
		setting(env, "ALLAUTH_AUTH_SECRET"),
		setting(env, "ALLAUTH_AUTH_SECRETS"),
	);
	const store = createPlatformIssuerStore(database);
	const policy = authPolicyRepository(database);
	const readSession = createPlatformIssuerSessionReader(env);
	const signer = createPlatformIssuerSigner({ database, env });
	const utilities = createPlatformUtilities({
		database,
		env,
		signingSecret,
		cookiePrefix,
		store,
		readSession,
		readBrowserBody,
	});
	const keyring = {
		async existingPublicKeys(client: PoolClient) {
			return (await readPlatformIssuerJwks(client)).document;
		},
	};
	const authenticateClient = createIssuerClientAuthenticator(
		issuer,
		new Set(trustedOrigins(env)),
	);
	const consentManagement = createOwnedProjectConsentManagement({
		store,
		readBody: readBrowserBody,
		async authorize(client, request, write) {
			if (
				request.headers.has("authorization") ||
				(write && request.headers.get("origin") !== issuer)
			)
				return null;
			const session = await readSession(request.headers, client);
			return !session ||
				session.user.banned ||
				session.user.directoryDisabled ||
				session.session.impersonatedBy
				? null
				: session.user.id;
		},
	});
	const clients = createOwnedProjectIssuerClients({
		trustedIP: (request) => trustedIP(request),
		store,
		signingSecret,
		trustedOrigins: new Set(trustedOrigins(env)),
		readBody: readBrowserBody,
		async readManagementUser(client, request, write) {
			const origin = request.headers.get("origin");
			if (
				request.headers.get("sec-fetch-site") === "cross-site" ||
				(origin && !trustedOrigins(env).includes(origin))
			)
				return null;
			const bearer = readLegacyServerSessionBearer(
				request.headers,
				signingSecret,
			);
			if (write && !origin && !bearer) return null;
			const token =
				bearer ??
				readLegacySessionCookie(
					request.headers,
					cookiePrefix + "session_token",
					signingSecret,
				);
			if (!token) return null;
			if (write)
				await client.query(
					'SELECT u.id FROM public."user" u JOIN public."session" s ON s."userId"=u.id WHERE s.token=$1 FOR UPDATE OF u',
					[token],
				);
			const current = await readPlatformHttpSession(client, token, 0);
			if (
				!current ||
				current.expired ||
				current.session.impersonatedBy ||
				current.user.banned ||
				current.user.directoryDisabled
			)
				return null;
			if (!current.user.twoFactorEnabled || !current.user.emailVerified) {
				const configured = await authPolicyRepository(client).read("platform");
				if (configured.policy.mfaMode === "required") return null;
			}
			return current.user;
		},
	});
	const authorization = createOwnedProjectIssuerAuthorization({
		database,
		schemaName: store.schemaName,
		store,
		issuer,
		endpointBase,
		loginPage: "/oauth/login",
		allowImpersonatedSession: true,
		signingSecret,
		readBody: readBrowserBody,
		async readSession(request, client) {
			const session = await readSession(request.headers, client);
			return session?.user.banned || session?.user.directoryDisabled
				? null
				: session;
		},
		async readAuthenticatedSession(client, identity) {
			const session = await readSession.readAuthenticated(client, identity);
			return session?.user.banned || session?.user.directoryDisabled
				? null
				: session;
		},
	});
	const token = createOwnedProjectIssuerToken({
		database,
		schemaName: store.schemaName,
		keys: encryptionKeys,
		store,
		issuer,
		endpointBase,
		authenticateClient,
		keyring: {
			signingKey: (client, pin) =>
				signer.resolveSigningKey(
					{ signingKeyId: pin?.kid, signingAlgorithm: pin?.alg },
					client,
				),
		},
	});
	const { activeAccess, introspect, revoke } =
		createOwnedProjectIssuerIntrospection({
			store,
			keyring,
			issuer,
			endpointBase,
			authenticateClient,
		});
	const userinfo = createOwnedProjectIssuerUserInfo({
		store,
		issuer,
		endpointBase,
		activeAccess,
	});
	const trustedIP = (request: Request) =>
		request.headers.get(isNodeRuntime(env) ? "x-real-ip" : "cf-connecting-ip");
	const sessions = createPlatformSessionIssuer({
		env,
		issuer,
		signingSecret,
		trustedIP,
	});
	const readPolicy = async () => (await policy.read("platform")).policy;
	const revocation = createPlatformSessionRevocation({ store, signer, env });

	const email = projectEmailEnvironment(env);
	const securitySecret = setting(env, "ALLAUTH_AUTH_SECRET");
	const notifyNewDevice = emailConfigured(email)
		? async (user: { name: string; email: string }, request: Request) => {
				const ip = trustedIP(request);
				await sendAuthEmail(email, {
					to: user.email,
					subject: "New sign-in to AllAuth",
					fromName: "AllAuth",
					react: authenticationEmail({
						title: "New device signed in",
						description: `Hello ${user.name}, a new device signed in to AllAuth.${ip ? ` IP address: ${ip}.` : ""} If this was unexpected, review your sessions and change your password.`,
						url: `${issuer}/account`,
						actionLabel: "Review account security",
					}),
				});
			}
		: undefined;
	const credentialOptions = {
		issuer,
		signingSecret,
		securitySecret,
		store,
		sessions,
		readPolicy,
		readBody: readBrowserBody,
		trustedIP,
		requireTrustedIP: isNodeRuntime(env),
		trustedOrigins: trustedOrigins(env),
		notifyNewDevice,
		continueAuthenticated: authorization.continueAuthenticated,
	};
	const manageMfa = createPlatformMfaEnrollment({
		...credentialOptions,
		keys: encryptionKeys,
		readSession,
	});
	const verifyPendingMfa = createPlatformPendingMfa({
		...credentialOptions,
		keys: encryptionKeys,
		readSession,
	});
	const mfa = createOwnedPendingMfa({
		schema: store.schemaName,
		cookiePrefix: "better-auth",
		transaction: store.transaction,
		signingSecret,
		secureCookies: secure,
		keys: encryptionKeys,
	});
	const cookies = createPlatformSessionCookies({
		sessions,
		revocation,
		cookiePrefix,
		signingSecret,
	});
	const cookieLifetime = async () =>
		(await readPolicy()).sessionExpiresInSeconds;
	const getSession = createPlatformGetSession({
		cookies,
		database,
		signingSecret,
		cookiePrefix,
		sessions,
		mfa,
		readPolicy,
		trustedIP,
		revocation,
	});
	const credentials = createPlatformCredentials({
		...credentialOptions,
		database,
		env,
		mfa,
		revocation,
	});
	const management = createPlatformManagement({
		...credentialOptions,
		database,
		env,
		keys: encryptionKeys,
		revocation,
	});
	const providerSignIn = createPlatformProviderSignIn({
		env,
		...credentialOptions,
		database,
		keys: encryptionKeys,
		mfa,
	});
	const passkeys = createPlatformPasskeys({
		...credentialOptions,
		database,
		mfa,
		readSession,
		readBody: readBrowserBody,
	});
	const signInWithPassword = createPlatformPasswordSignIn({
		env,
		...credentialOptions,
		database,
		deviceCookies:
			securitySecret === signingSecret
				? sessions
				: createPlatformSessionIssuer({
						issuer,
						signingSecret: securitySecret,
						trustedIP,
					}),
		mfa,
	});
	const deviceOptions = {
		database,
		schemaName: store.schemaName,
		store,
		issuer,
		endpointBase,
		platformOrigin: issuer,
		trustedOrigins: trustedOrigins(env),
		trustedIP,
		authenticateClient,
		readBody: readBrowserBody,
		readSession: (request: Request, client: PoolClient) =>
			readSession(request.headers, client),
	};
	const device = createOwnedProjectIssuerDevice(deviceOptions);
	const mcpDevice = createOwnedProjectIssuerDevice({
		...deviceOptions,
		standalonePlatformMcp: true,
		trustedOrigins: [],
		requireBrowserMfa: async () =>
			(await policy.read("platform")).policy.mfaMode === "required",
	});
	const mcpDeviceToken = createPlatformMcpDeviceToken({
		issuer,
		store,
		trustedIP,
		policy: readPolicy,
		sessions,
	});
	function browserRequest(request: Request): Request | Response {
		const path = new URL(request.url).pathname.slice("/api/auth".length);
		if (cookieOnlyFeaturePath(path) && request.headers.has("authorization"))
			return issuerJSON(
				{
					code: "FORBIDDEN",
					message: "Use your signed-in browser session for this action.",
				},
				403,
			);
		if (
			["GET", "HEAD", "OPTIONS"].includes(request.method) ||
			!request.headers.has("cookie") ||
			/^\/sso\/saml2\/sp\/(acs|slo)\//.test(path)
		)
			return request;
		const origin = request.headers.get("origin");
		const referer = request.headers.get("referer");
		let source = origin;
		if (
			origin === "null" &&
			request.headers.get("sec-fetch-site") === "same-origin"
		)
			source = issuer;
		else if (!source && referer && URL.canParse(referer))
			source = new URL(referer).origin;
		if (!source || source === "null")
			return issuerJSON(
				{ code: "MISSING_OR_NULL_ORIGIN", message: "Missing or null Origin" },
				403,
			);
		if (!trustedOrigins(env).includes(source))
			return issuerJSON(
				{ code: "INVALID_ORIGIN", message: "Invalid origin" },
				403,
			);
		if (source === origin) return request;
		const headers = new Headers(request.headers);
		headers.set("origin", source);
		return new Request(request, { headers });
	}

	async function dispatchDevice(request: Request) {
		if (
			!platformIssuerDevicePath(request) &&
			new URL(request.url).pathname !== "/api/auth/device/token"
		)
			return;
		const checked = browserRequest(request);
		if (checked instanceof Response)
			return { kind: "response" as const, response: checked };
		request = checked;
		const selected = await routePlatformIssuerDevice(database, request);
		if (!selected) return;
		if (selected.kind === "response") return selected;
		const standalonePath = platformIssuerDevicePath(selected.request);
		const response =
			selected.kind === "oauth"
				? await device(selected.path, selected.request, selected.prepared)
				: standalonePath
					? await mcpDevice(standalonePath, selected.request, selected.prepared)
					: await mcpDeviceToken(selected.request);
		if (!response)
			throw new Error("The shared OAuth device route is unavailable.");
		return {
			kind: "response" as const,
			response: await cookies.complete(request, response, cookieLifetime),
		};
	}

	function clearBrowserSession(headers: Headers, incoming: Request) {
		const names = new Set(
			["session_token", "session_data", "dont_remember"].map(
				(name) => cookiePrefix + name,
			),
		);
		for (const pair of (incoming.headers.get("cookie") ?? "").split(";")) {
			const name = pair.split("=", 1)[0]?.trim();
			if (
				name?.startsWith(`${cookiePrefix}session_data.`) &&
				/^\d+$/.test(name.slice(`${cookiePrefix}session_data.`.length))
			)
				names.add(name);
		}
		for (const name of names)
			headers.append(
				"set-cookie",
				`${name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? "; Secure" : ""}`,
			);
	}

	async function logout(
		path: "/oauth2/end-session" | "/oauth2/end-session/confirm",
		request: Request,
	) {
		const { policy: current } = await policy.read("platform");
		return createPlatformIssuerLogout({
			store,
			signer,
			env,
			requireMfa: current.mfaMode === "required",
			readBody: readBrowserBody,
			clearBrowserSession,
		})(path, request);
	}

	const manageSessions = createPlatformSessionManagement({
		cookies,
		cookiePrefix,
		signingSecret,
		sessions,
		revocation,
		trustedIP,
		trustedOrigins: trustedOrigins(env),
		readBody: readBrowserBody,
		readPolicy,
		clearBrowserSession,
	});

	async function accountSessions(request: Request, input?: { id: string }) {
		const write = input !== undefined;
		if (
			request.headers.has("authorization") ||
			(write &&
				(request.headers.get("origin") !== issuer ||
					request.headers.get("sec-fetch-site") === "cross-site"))
		)
			return issuerJSON({ code: "FORBIDDEN" }, 403);
		const body = write
			? z.strictObject({ id: z.string().min(1).max(160) }).safeParse(input)
			: undefined;
		if (body && !body.success) return issuerJSON({ code: "INVALID_BODY" }, 400);
		const { policy: configured } = await policy.read("platform");
		return revocation.transaction(async (client) => {
			const current = await readSession(request.headers, client);
			if (!current) return issuerJSON({ code: "UNAUTHORIZED" }, 401);
			if (
				current.user.banned ||
				current.user.directoryDisabled ||
				!current.user.emailVerified ||
				(configured.mfaMode === "required" &&
					!current.session.impersonatedBy &&
					!current.user.twoFactorEnabled)
			)
				return issuerJSON({ code: "FORBIDDEN" }, 403);
			if (!body) {
				const { rows } = await client.query(
					`SELECT id, "createdAt", "expiresAt", "ipAddress", "userAgent" FROM public."session"
					WHERE "userId"=$1 AND "expiresAt">clock_timestamp() ORDER BY "createdAt" DESC, id LIMIT 100`,
					[current.user.id],
				);
				return issuerJSON({
					sessions: rows,
					currentSessionId: current.session.id,
				});
			}
			const target = await client.query<{
				id: string;
				token: string;
				userId: string;
			}>(
				'SELECT id,token,"userId" FROM public."session" WHERE id=$1 AND "userId"=$2 FOR UPDATE',
				[body.data.id, current.user.id],
			);
			if (!target.rows[0]) return issuerJSON({ code: "NOT_FOUND" }, 404);
			await revocation.revokeSession(
				client,
				target.rows[0],
				"/account/sessions/revoke",
				current.user.id,
			);
			const response = issuerJSON({ success: true });
			if (body.data.id === current.session.id)
				clearBrowserSession(response.headers, request);
			return response;
		});
	}

	async function routeRequest(request: Request): Promise<Response | undefined> {
		const url = new URL(request.url);
		if (url.origin !== issuer || !url.pathname.startsWith("/api/auth/")) return;
		const path = url.pathname.slice("/api/auth".length);
		// These operations are server-only. The console authorizes its own application/resource transactions.
		if (path.startsWith("/admin/oauth2/"))
			return new Response(null, { status: 404 });
		if (path === "/get-session" || path === "/get-session/")
			return getSession(request);
		const sessionAction = await manageSessions(path, request);
		if (sessionAction) return sessionAction;
		if (path === "/account/sessions" && request.method === "GET")
			return accountSessions(request);
		if (path === "/account/sessions/revoke" && request.method === "POST") {
			const input = z
				.strictObject({ id: z.string().min(1).max(160) })
				.safeParse(await readBrowserBody(request));
			return input.success
				? accountSessions(request, input.data)
				: issuerJSON({ code: "INVALID_BODY" }, 400);
		}
		if (
			path === "/broker-two-factor/browser-handoff" &&
			request.method === "GET"
		) {
			const queries = url.searchParams.getAll("oauth_query");
			const handoff =
				queries.length === 1
					? await brokerMfa.browserHandoff(request.headers, queries[0]!)
					: { url: null };
			return issuerJSON(handoff, queries.length === 1 ? 200 : 400);
		}
		const social = await providerSignIn(path, request);
		if (social) return cookies.complete(request, social, cookieLifetime);
		const passkey = await passkeys(path, request);
		if (passkey) return cookies.complete(request, passkey, cookieLifetime);
		const account = await credentials(path, request);
		if (account) return cookies.complete(request, account, cookieLifetime);
		const primary = await signInWithPassword(request);
		if (primary) return cookies.complete(request, primary, cookieLifetime);
		const mfa = (await manageMfa(request)) ?? (await verifyPendingMfa(request));
		if (mfa) return cookies.complete(request, mfa, cookieLifetime);
		const managed = await management(path, request);
		if (managed) return cookies.complete(request, managed, cookieLifetime);
		const route = protocolRoutes.get(path);
		if (!route?.methods.includes(request.method)) return;
		if (path.startsWith("/oauth2/") && request.headers.has("cookie")) {
			const { policy: configured } = await policy.read("platform");
			if (configured.mfaMode === "required") {
				const session = await readSession(request.headers, database);
				if (
					session &&
					!session.session.impersonatedBy &&
					(!session.user.emailVerified || !session.user.twoFactorEnabled)
				)
					return issuerJSON(
						{
							message:
								"This application requires an already verified account enrolled in MFA.",
						},
						403,
					);
			}
		}
		const ip = trustedIP(request);
		const denied = await store.transaction((client) =>
			admitOwnedProjectNativeRoute(client, ip, path, {
				max: route.max,
				windowMs: 60_000,
			}),
		);
		if (denied) return denied;
		if (platformUtilityRoutes.has(path)) return utilities(path, request);
		if (path === "/oauth2/register")
			return issuerJSON(
				{
					error: "access_denied",
					error_description: "Client registration is disabled",
				},
				403,
			);
		if (issuerClientRoutes.has(path)) return clients(path, request);
		switch (path) {
			case "/oauth2/token":
				return token(request);
			case "/oauth2/introspect":
				return introspect(request);
			case "/oauth2/revoke":
				return revoke(request);
			case "/oauth2/userinfo":
				return userinfo(request);
			case "/oauth2/end-session":
			case "/oauth2/end-session/confirm":
				return logout(path, request);
			case "/oauth2/get-consent":
			case "/oauth2/get-consents":
			case "/oauth2/update-consent":
			case "/oauth2/delete-consent":
				return consentManagement(path, request);
			case "/jwks": {
				let keys = await readPlatformIssuerJwks(database);
				if (keys.keyStoreEmpty) {
					await signer.resolveSigningKey();
					keys = await readPlatformIssuerJwks(database);
				}
				return issuerJSON(keys.document);
			}
			default:
				return authorization(path, request);
		}
	}

	async function dispatch(request: Request) {
		const checked = browserRequest(request);
		if (checked instanceof Response) return checked;
		const response = await routeRequest(checked);
		return response && localizeAuthError(request, response);
	}

	const brokerMfa = createPlatformBrokerMfa({
		database,
		issuer,
		signingSecret,
		keys: encryptionKeys,
		dispatch,
	});

	async function authEngine(): Promise<AuthEngine> {
		const server = await management.engine();
		const missing = () =>
			new Response(null, {
				status: 404,
				headers: { "cache-control": "no-store" },
			});
		return {
			...server,
			async dispatch(request) {
				const incoming = new URL(request.url);
				const bound =
					incoming.origin === issuer
						? request
						: new Request(
								issuer + incoming.pathname + incoming.search,
								request,
							);
				const device = await dispatchDevice(bound);
				return device?.response ?? (await dispatch(bound)) ?? missing();
			},
			readIssuerMetadata: async () => readPlatformIssuerMetadata(env),
			readOAuthContext: (request) =>
				readPlatformIssuerContext(request, env, database),
			async readPrincipal(headers) {
				const current = await readSession(headers, database);
				if (!current || current.user.directoryDisabled) return null;
				const { user, session } = current;
				if (
					!session.impersonatedBy &&
					(!user.twoFactorEnabled || !user.emailVerified) &&
					(await readPolicy()).mfaMode === "required"
				)
					return null;
				return {
					session: {
						id: session.id,
						userId: session.userId,
						impersonatedBy: session.impersonatedBy ?? undefined,
					},
					user: {
						id: user.id,
						name: user.name,
						email: user.email,
						emailVerified: user.emailVerified,
						role: user.role ?? undefined,
						banned: user.banned ?? undefined,
					},
				};
			},
			readSession(request) {
				const url = new URL(endpointBase + "/get-session");
				if (new URL(request.url).searchParams.get("disableRefresh") === "true")
					url.searchParams.set("disableRefresh", "true");
				return getSession(new Request(url, { headers: request.headers }));
			},
			listAccountSessions: (request) => accountSessions(request),
			revokeAccountSession: (request, body) => accountSessions(request, body),
			// Directory keys are issued for registered projects only.
			readDirectory: async () => missing(),
		};
	}

	return {
		authEngine,
		accountSessions,
		brokerMfa,
		dispatch,
		dispatchDevice,
		continueAuthenticated: authorization.continueAuthenticated,
	};
}
