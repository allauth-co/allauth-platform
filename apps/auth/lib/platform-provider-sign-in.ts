import type { Pool, PoolClient } from "pg";
import type { AuthPolicy } from "./auth-policy/policy";
import type { AuthEnvironment } from "./configuration";
import { hostedSocialSignInRequests } from "./domains/hosted-oauth-requests";
import { providerOptions, readOAuth } from "./managed/oauth-storage";
import type { createPlatformIssuerStore } from "./platform-issuer-store";
import {
	createPlatformSessionIssuer,
	platformMfaDestination,
} from "./platform-session-issuance";
import { platformSocialProviders } from "./platform-social-providers";
import type { LegacyMfaKeys } from "./projects/legacy-mfa-record";
import { readLegacySessionCookie } from "./projects/legacy-session-cookie";
import type { createOwnedPendingMfa } from "./projects/owned-mfa";
import type { ProjectUser } from "./projects/owned-project-engine-store";
import {
	afterOwnedProjectCommit,
	projectUserResponse,
	recordOwnedProjectEvent,
} from "./projects/owned-project-engine-store";
import {
	readProviderProjectIssuerQuery,
	readSignedProjectIssuerQuery,
} from "./projects/owned-project-issuer-authorization-query";
import {
	issuerForm,
	issuerJSON,
	ProjectOAuthError,
} from "./projects/owned-project-issuer-http";
import { admitOwnedProjectNativeRoute } from "./projects/owned-project-native-admission";
import {
	createOwnedProjectOAuth,
	ownedProjectHostedSocialContinuationInput,
	ownedProjectOAuthStartInput,
} from "./projects/owned-project-oauth";
import {
	createOwnedProjectSecurity,
	projectSecurityBlockedCode,
	projectSecurityBlockedMessage,
} from "./projects/owned-project-security";
import {
	createOwnedProjectSso,
	ownedProjectSsoInput,
} from "./projects/owned-project-sso";
import { samlPostResponse } from "./projects/owned-project-sso-saml";

export function createPlatformProviderSignIn(options: {
	database: Pool;
	issuer: string;
	env: AuthEnvironment;
	signingSecret: string;
	securitySecret: string;
	keys: LegacyMfaKeys;
	sessions: ReturnType<typeof createPlatformSessionIssuer>;
	mfa: ReturnType<typeof createOwnedPendingMfa>;
	store: ReturnType<typeof createPlatformIssuerStore>;
	readPolicy: () => Promise<AuthPolicy>;
	readBody: (request: Request, limit?: number) => Promise<unknown>;
	trustedIP: (request: Request) => string | null;
	requireTrustedIP: boolean;
	trustedOrigins: readonly string[];
	notifyNewDevice?: (
		user: { name: string; email: string },
		request: Request,
	) => Promise<void>;
	continueAuthenticated: (
		request: Request,
		query: URLSearchParams,
		identity: { id: string; userId: string },
		mode: "navigation" | "json",
	) => Promise<Response>;
}) {
	const { issuer, signingSecret, sessions, store, mfa } = options;
	const providers = platformSocialProviders(options.env, issuer);
	type Provider = keyof typeof providers | "allauth_oidc";
	function configured(value: unknown): value is Provider {
		// Presence of a managed connection is checked from the current policy before use.
		if (value === "allauth_oidc") return true;
		return (
			(value === "google" || value === "github" || value === "microsoft") &&
			Boolean(providers[value])
		);
	}
	const secure = issuer.startsWith("https:");
	const prefix = `${secure ? "__Secure-" : ""}better-auth.`;
	const security = createOwnedProjectSecurity({
		secret: options.securitySecret,
		trustedIP: options.trustedIP,
		requireTrustedIP: options.requireTrustedIP,
	});
	const deviceCookies =
		options.securitySecret === signingSecret
			? sessions
			: createPlatformSessionIssuer({
					issuer,
					signingSecret: options.securitySecret,
					trustedIP: options.trustedIP,
				});

	type Authenticated = {
		session: { id: string; createdAt: Date };
		user: { id: string; name: string; email: string };
		destination: string;
		notify: boolean;
	};

	async function complete(
		client: PoolClient,
		{
			request,
			user,
			destination,
		}: { request: Request; user: ProjectUser; destination: string },
		policy: AuthPolicy,
		providerId: string,
		callbackPath: string,
		managed: boolean,
		onAuthenticated?: (signedIn: Authenticated) => void,
	) {
		const direct =
			callbackPath === "/sign-in/social" ||
			callbackPath === "/one-tap/callback";
		if (
			user.banned ||
			user.directoryDisabled ||
			(user.directoryManaged && !managed) ||
			user.isAnonymous ||
			(policy.mfaMode === "required" &&
				(!user.twoFactorEnabled || !user.emailVerified))
		)
			return issuerJSON(
				{
					code: "FORBIDDEN",
					message: "Sign-in is unavailable for this account.",
				},
				403,
			);
		if (await security.denySession(client, request, user.email))
			return issuerJSON(
				{
					code: projectSecurityBlockedCode,
					message: projectSecurityBlockedMessage,
				},
				429,
			);
		const headers = new Headers();
		if (user.twoFactorEnabled) {
			const trust = await mfa.rotateTrustedDevice(
				client,
				user.id,
				request.headers,
			);
			if (trust.setCookie) headers.append("set-cookie", trust.setCookie);
			if (!trust.trusted) {
				const challenge = await mfa.issue(client, user.id);
				if (!challenge) return issuerJSON({ code: "FORBIDDEN" }, 403);
				const target = platformMfaDestination(
					new URL(destination),
					issuer,
					signingSecret,
					true,
				);
				headers.set("location", target.href);
				headers.append("set-cookie", sessions.expire("session_token"));
				headers.append("set-cookie", challenge.setCookie);
				await recordOwnedProjectEvent(client, {
					type: "auth.mfa-required",
					outcome: "success",
					metadata: { path: callbackPath },
				});
				if (direct) {
					headers.delete("location");
					return Response.json(
						{
							twoFactorRedirect: true,
							twoFactorMethods: challenge.twoFactorMethods,
						},
						{ headers },
					);
				}
				return new Response(null, { status: 302, headers });
			}
		}
		const remembered = !readLegacySessionCookie(
			request.headers,
			prefix + "dont_remember",
			signingSecret,
		);
		const lifetime = remembered ? policy.sessionExpiresInSeconds : 86_400;
		const session = await sessions.issue(client, {
			userId: user.id,
			lifetime,
			request,
			path: callbackPath,
		});
		await recordOwnedProjectEvent(client, {
			type: "auth.sign-in",
			outcome: "success",
			actorId: user.id,
			userId: user.id,
			targetId: session.id,
			metadata: {
				path: callbackPath,
				method: callbackPath.startsWith("/sso/") ? "enterprise" : "social",
				provider: providerId,
			},
		});
		headers.append(
			"set-cookie",
			sessions.cookie(
				"session_token",
				session.token,
				remembered ? lifetime : undefined,
			),
		);
		const device = user.emailVerified
			? await security.registerDevice(
					client,
					request,
					user.id,
					readLegacySessionCookie(
						request.headers,
						prefix + "control_device",
						options.securitySecret,
					),
				)
			: undefined;
		if (device)
			headers.append(
				"set-cookie",
				deviceCookies.cookie("control_device", device.token, 180 * 86_400),
			);
		headers.append(
			"set-cookie",
			`better-auth.last_used_login_method=${callbackPath.startsWith("/sso/") ? "sso" : providerId}; Path=/; SameSite=Lax; Max-Age=2592000${secure ? "; Secure" : ""}`,
		);
		if (onAuthenticated)
			afterOwnedProjectCommit(client, () =>
				onAuthenticated({
					session,
					user,
					destination,
					notify: Boolean(device?.notify),
				}),
			);
		if (direct) {
			return Response.json(
				{
					...(callbackPath === "/sign-in/social" ? { redirect: false } : {}),
					token: session.token,
					user: projectUserResponse(user),
				},
				{ headers },
			);
		}
		headers.set("location", destination);
		return new Response(null, { status: 302, headers });
	}

	async function provider(
		id: string,
		policy: AuthPolicy,
		onAuthenticated?: (signedIn: Authenticated) => void,
	) {
		return createOwnedProjectOAuth({
			database: options.database,
			project: { schemaName: store.schemaName, slug: "platform" },
			baseURL: issuer,
			basePath: "/api/auth",
			trustedOrigins: options.trustedOrigins,
			signingSecret,
			tokenKeys: options.keys,
			signUpEnabled: policy.signUpEnabled,
			requireEmailVerification: policy.requireEmailVerification,
			async authorizeLinkedAccounts(_client, { user }) {
				return (
					policy.mfaMode !== "required" ||
					Boolean(user.emailVerified && user.twoFactorEnabled)
				);
			},
			defaultErrorURL: `${issuer}/auth-error`,
			...providers,
			...(id === "allauth_oidc"
				? providerOptions(
						await readOAuth(options.database, "platform"),
						"platform",
						options.env,
						issuer + "/api/auth",
					)
				: {}),
			denyProviderProfile: (client, request, email) =>
				security.denyProvisioning(client, request, email),
			prepareProviderSignup: (client, request, email) =>
				security.prepareProviderSignup(client, request, email),
			complete: (client, input) =>
				complete(
					client,
					input,
					policy,
					input.provider,
					input.transport === "id-token"
						? new URL(input.request.url).pathname.slice("/api/auth".length)
						: "/callback/" + input.provider,
					false,
					onAuthenticated,
				),
		});
	}

	function enterprise(
		policy: AuthPolicy,
		onAuthenticated?: (signedIn: Authenticated) => void,
	) {
		return createOwnedProjectSso({
			database: options.database,
			project: { schemaName: "public", slug: "platform" },
			baseURL: issuer,
			basePath: "/api/auth",
			trustedOrigins: options.trustedOrigins,
			signingSecret,
			tokenKeys: options.keys,
			signUpEnabled: policy.signUpEnabled,
			defaultErrorURL: `${issuer}/auth-error`,
			saml: true,
			denyProviderProfile: security.denyProvisioning,
			prepareProviderSignup: security.prepareProviderSignup,
			complete: (client, input) =>
				complete(
					client,
					input,
					policy,
					input.providerId,
					input.protocol === "saml" ? "/sso/saml2/sp/acs" : "/sso/callback",
					input.managed,
					onAuthenticated,
				),
		});
	}

	async function stateProvider(
		state: string | undefined,
		protocol: "social" | "oidc" | "saml",
		legacyProvider?: Provider,
	): Promise<string | null> {
		if (!state || !/^(?:[A-Za-z0-9_-]{32}|[A-Za-z0-9_-]{43})$/.test(state))
			return null;
		const { rows } = await options.database.query<{ value: string }>(
			'SELECT value FROM public."verification" WHERE identifier=$1 AND "expiresAt">now() ORDER BY id LIMIT 2',
			[`auth-state:${state}`],
		);
		if (rows.length !== 1) return null;
		try {
			const context = JSON.parse(rows[0]!.value)?.serverContext;
			if (protocol === "social") {
				const bound = context?.ownedProjectProvider;
				if (configured(bound)) return bound;
				return state.length === 32 && !context && legacyProvider
					? legacyProvider
					: null;
			}
			if (
				(protocol === "saml") !==
				(typeof context?.allauthSamlRequestId === "string")
			)
				return null;
			const providerId = context?.ssoProviderReference?.providerId;
			return typeof providerId === "string" &&
				/^[A-Za-z0-9._-]{1,128}$/.test(providerId)
				? providerId
				: null;
		} catch {
			return null;
		}
	}

	async function notifyDevice(
		signedIn: Authenticated | undefined,
		request: Request,
	) {
		if (!signedIn?.notify || !options.notifyNewDevice) return;
		try {
			await options.notifyNewDevice(signedIn.user, request);
		} catch {
			await store.transaction((client) =>
				security.notificationFailed(client, request, signedIn.user.id),
			);
		}
	}

	return async function dispatch(path: string, request: Request) {
		const callbackId = path.slice("/callback/".length);
		const social =
			path.startsWith("/callback/") && configured(callbackId)
				? callbackId
				: null;
		const socialCallback = /^\/callback\/[a-zA-Z0-9._-]{1,128}$/.test(path);
		if (socialCallback && request.method === "POST") {
			const url = new URL(request.url);
			const media = request.headers
				.get("content-type")
				?.split(";")[0]
				?.trim()
				.toLowerCase();
			let body: unknown;
			try {
				body =
					media === "application/x-www-form-urlencoded"
						? Object.fromEntries(await issuerForm(request))
						: await options.readBody(request);
			} catch (error) {
				if (error instanceof ProjectOAuthError) return error.response();
				throw error;
			}
			if (!body || typeof body !== "object" || Array.isArray(body))
				return issuerJSON(
					{ code: "VALIDATION_ERROR", message: "Invalid callback request." },
					400,
				);
			const target = new URL(url.pathname, issuer);
			for (const name of [
				"code",
				"error",
				"device_id",
				"error_description",
				"state",
				"user",
				"iss",
			]) {
				const value =
					url.searchParams.get(name) ??
					(Object.hasOwn(body, name) ? Reflect.get(body, name) : undefined);
				if (value === undefined) continue;
				if (
					typeof value !== "string" ||
					url.searchParams.getAll(name).length > 1
				)
					return issuerJSON(
						{ code: "VALIDATION_ERROR", message: "Invalid callback request." },
						400,
					);
				target.searchParams.set(name, value);
			}
			return Response.redirect(target.href, 302);
		}
		if (socialCallback && request.method === "GET" && !social)
			return Response.redirect(
				new URL(
					new URL(request.url).searchParams.has("state")
						? "/auth-error?error=state_mismatch"
						: "/auth-error?error=state_not_found",
					issuer,
				),
				302,
			);
		const oidc =
			request.method === "GET" &&
			/^\/sso\/callback\/([A-Za-z0-9._-]{1,128})$/.exec(path);
		const shared = request.method === "GET" && path === "/sso/callback";
		const saml =
			request.method === "POST" &&
			/^\/sso\/saml2\/sp\/acs\/([A-Za-z0-9._-]{1,128})$/.exec(path);
		if ((social && request.method === "GET") || oidc || shared || saml) {
			const states = new URL(request.url).searchParams.getAll("state");
			const state = saml
				? (await samlPostResponse(request.clone() as Request))?.relay
				: states.length === 1
					? states[0]
					: undefined;
			const bound = await stateProvider(
				state,
				saml ? "saml" : social ? "social" : "oidc",
				social ?? undefined,
			);
			const providerId = shared
				? bound
				: (oidc && oidc[1]) || (saml && saml[1]) || social;
			if (!providerId || bound !== providerId) {
				if (social)
					return Response.redirect(
						new URL(
							state
								? "/auth-error?error=state_mismatch"
								: "/auth-error?error=state_not_found",
							issuer,
						),
						302,
					);
				if (!shared) return;
				return Response.redirect(
					new URL("/auth-error?error=invalid_state", issuer),
					302,
				);
			}
			const blocked = await store.transaction((client) =>
				security.admit(client, request),
			);
			if (blocked)
				return issuerJSON(
					{
						code: projectSecurityBlockedCode,
						message: projectSecurityBlockedMessage,
					},
					429,
				);
			let signedIn: Authenticated | undefined;
			const onAuthenticated = (value: Authenticated) => {
				signedIn = value;
			};
			const policy = await options.readPolicy();
			const response = saml
				? await enterprise(policy, onAuthenticated).samlCallback(
						request,
						providerId,
					)
				: oidc || shared
					? await enterprise(policy, onAuthenticated).callback(
							request,
							providerId,
						)
					: await (await provider(social!, policy, onAuthenticated)).callback(
							request,
							social!,
						);
			if (!signedIn) return response;
			const { session, user, destination } = signedIn;
			await notifyDevice(signedIn, request);
			const target = new URL(destination);
			if (target.origin !== issuer || target.pathname !== "/oauth2/continue")
				return response;
			const signed = readProviderProjectIssuerQuery(
				target.searchParams.toString(),
				signingSecret,
			);
			if (!signed || signed.consentSessionId) return response;
			const remaining = signed.params
				.get("prompt")
				?.split(" ")
				.filter((item) => item !== "login")
				.join(" ");
			if (remaining) signed.params.set("prompt", remaining);
			else signed.params.delete("prompt");
			if (session.createdAt.getTime() >= signed.issuedAt)
				signed.params.delete("max_age");
			const mode = request.headers.get("sec-fetch-mode")?.toLowerCase();
			const accept = request.headers.get("accept")?.toLowerCase() ?? "";
			const navigation =
				mode === "navigate" ||
				(!mode &&
					(accept.includes("text/html") ||
						accept.includes("application/xhtml+xml")));
			const continued = await options.continueAuthenticated(
				request,
				signed.params,
				{ id: session.id, userId: user.id },
				navigation ? "navigation" : "json",
			);
			const result = new Response(continued.body, continued);
			for (const cookie of response.headers.getSetCookie())
				result.headers.append("set-cookie", cookie);
			result.headers.set("referrer-policy", "no-referrer");
			return result;
		}
		if (path === "/sign-in/sso" && request.method === "POST") {
			const input = ownedProjectSsoInput.safeParse(
				await options.readBody(request.clone() as Request),
			);
			if (!input.success || input.data.callbackURL === undefined)
				return issuerJSON(
					{
						code: "VALIDATION_ERROR",
						message: "A valid SSO callback URL is required.",
					},
					400,
				);
			const denied = await store.transaction(
				async (client) =>
					(await admitOwnedProjectNativeRoute(
						client,
						options.trustedIP(request),
						path,
						{ max: 3, windowMs: 10_000 },
					)) ??
					((await security.admit(client, request))
						? issuerJSON(
								{
									code: projectSecurityBlockedCode,
									message: projectSecurityBlockedMessage,
								},
								429,
							)
						: null),
			);
			return (
				denied ??
				enterprise(await options.readPolicy()).start(request, input.data)
			);
		}
		const oneTap = path === "/one-tap/callback";
		if ((!oneTap && path !== "/sign-in/social") || request.method !== "POST")
			return;
		if (oneTap && !providers.google) return;
		const raw = await options.readBody(request.clone() as Request, 36 * 1024);
		const body =
			oneTap && raw && typeof raw === "object" && "idToken" in raw
				? {
						provider: "google",
						idToken: { token: raw.idToken },
						callbackURL: "callbackURL" in raw ? raw.callbackURL : undefined,
					}
				: raw;
		if (
			!body ||
			typeof body !== "object" ||
			!("provider" in body) ||
			typeof body.provider !== "string"
		)
			return issuerJSON(
				{
					code: "VALIDATION_ERROR",
					message: "The sign-in request is invalid.",
				},
				400,
			);
		if (!configured(body.provider) || (oneTap && body.provider !== "google"))
			return issuerJSON(
				{ code: "PROVIDER_NOT_FOUND", message: "Provider not found" },
				404,
			);
		const { oauth_query, ...input } = body as Record<string, unknown>;
		if (
			oauth_query !== undefined &&
			(typeof oauth_query !== "string" ||
				!readSignedProjectIssuerQuery(oauth_query, signingSecret))
		)
			return issuerJSON({ error: "invalid_signature" }, 400);
		if (typeof oauth_query === "string") {
			input.callbackURL = `${issuer}/oauth2/continue?${oauth_query}`;
		}
		for (const raw of [input.callbackURL, input.newUserCallbackURL]) {
			if (typeof raw !== "string" || !URL.canParse(raw, issuer)) continue;
			const target = new URL(raw, issuer);
			if (target.origin !== issuer || target.pathname !== "/oauth2/continue")
				continue;
			const query = target.searchParams.toString();
			if (!readSignedProjectIssuerQuery(query, signingSecret))
				return issuerJSON({ error: "invalid_signature" }, 400);
		}
		let parsed = ownedProjectOAuthStartInput.safeParse(input);
		if (!parsed.success) {
			const long = ownedProjectHostedSocialContinuationInput.safeParse(input);
			if (!long.success)
				return issuerJSON(
					{ code: "VALIDATION_ERROR", message: "Invalid sign-in request." },
					400,
				);
			hostedSocialSignInRequests.add(request);
			parsed = { success: true, data: long.data };
		}
		const limited = await store.transaction(async (client) => {
			const rate = await admitOwnedProjectNativeRoute(
				client,
				options.trustedIP(request),
				path,
				oneTap ? { max: 100, windowMs: 60_000 } : { max: 3, windowMs: 10_000 },
			);
			if (rate) return rate;
			if (await security.admit(client, request))
				return issuerJSON(
					{
						code: projectSecurityBlockedCode,
						message: projectSecurityBlockedMessage,
					},
					429,
				);
			return null;
		});
		if (limited) return limited;
		let signedIn: Authenticated | undefined;
		const handler = await provider(
			body.provider,
			await options.readPolicy(),
			(value) => {
				signedIn = value;
			},
		);
		const response = await handler.start(request, parsed.data);
		await notifyDevice(signedIn, request);
		return response;
	};
}
