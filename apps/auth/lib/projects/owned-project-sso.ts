import { createHmac } from "node:crypto";
import { createRemoteJWKSet, customFetch as joseFetch, jwtVerify } from "jose";
import * as oauth from "oauth4webapi";
import type { Pool, PoolClient } from "pg";
import * as z from "zod";
import { validAvatarPath } from "../avatars/protocol";
import type { LegacyMfaKeys } from "./legacy-mfa-record";
import { readLegacySessionCookie } from "./legacy-session-cookie";
import {
	projectAdditionalAuthorizationParams,
	setProjectAdditionalAuthorizationParams,
} from "./owned-project-authorization-params";
import { markOwnedCallbackFailure } from "./owned-project-callback-failure";
import type { OwnedProjectEmailAliases } from "./owned-project-email-aliases";
import type { ProjectUser } from "./owned-project-engine-store";
import type { ProjectSsoAdmission } from "./owned-project-sso-admission";
import {
	createSsoProfileAdmission,
	ssoPolicyErrorDescription,
	ssoSessionErrorCode,
} from "./owned-project-sso-admission";
import type { SsoFetch } from "./owned-project-sso-network";
import {
	fetchPublicSsoEndpoint,
	ssoHttpsUrl,
} from "./owned-project-sso-network";
import type { ProjectSsoKeyResolver } from "./owned-project-sso-oidc";
import {
	projectOidcClientAuth,
	resolveProjectOidc,
	ssoScope,
} from "./owned-project-sso-oidc";
import { createOwnedProjectSaml } from "./owned-project-sso-saml";
import type { ProjectEncryptedSamlApproval } from "./owned-project-sso-saml-approval";
import type { ProjectCustomSamlTransport } from "./owned-project-sso-saml-eligibility";
import type { ProjectEncryptedSamlFixtureAdmission } from "./owned-project-sso-saml-fixture-admission";
import { allowsEncryptedSamlFixtureProvider } from "./owned-project-sso-saml-fixture-admission";
import type {
	SsoIdentity,
	SsoProvider,
	SsoState,
} from "./owned-project-sso-store";
import {
	createProjectSsoStore,
	sameSsoProvider,
	ssoProviderId,
	ssoProviderReference,
} from "./owned-project-sso-store";
import type { Project } from "./registry";
import { projectOrigin, projectSlug } from "./validation";

const unsafeURL = /[\\\u0000-\u0020\u007f]/;
const defaultScopes = ["openid", "email", "profile", "offline_access"];
// OAuth 2.0 §4.1.2.1 and OpenID Connect Core §3.1.2.6.
const authorizationErrorCodes = new Set([
	"invalid_request",
	"unauthorized_client",
	"access_denied",
	"unsupported_response_type",
	"invalid_scope",
	"server_error",
	"temporarily_unavailable",
	"interaction_required",
	"login_required",
	"account_selection_required",
	"consent_required",
	"invalid_request_uri",
	"invalid_request_object",
	"request_not_supported",
	"request_uri_not_supported",
	"registration_not_supported",
]);
const authorizationResultFields = ["code", "id_token", "access_token", "token"];
const algorithms = [
	"RS256",
	"RS384",
	"RS512",
	"PS256",
	"PS384",
	"PS512",
	"ES256",
	"ES384",
	"ES512",
	"EdDSA",
	"Ed25519",
];

export const ownedProjectSsoInput = z.strictObject({
	providerId: ssoProviderId.optional(),
	organizationSlug: z.string().min(1).max(160).optional(),
	domain: z.string().min(1).max(253).optional(),
	email: z.email().max(320).optional(),
	providerType: z.enum(["oidc", "saml"]).optional(),
	sdkProxy: z.literal(true).optional(),
	callbackURL: z.string().max(2048).optional(),
	newUserCallbackURL: z.string().max(2048).optional(),
	errorCallbackURL: z.string().max(2048).optional(),
	loginHint: z.string().max(320).optional(),
	scopes: z.array(ssoScope).max(24).optional(),
	additionalParams: projectAdditionalAuthorizationParams,
	requestSignUp: z.boolean().optional(),
});
export type OwnedProjectSsoInput = z.infer<typeof ownedProjectSsoInput>;

export type ProjectEnterpriseCallbackPath =
	| "/sso/callback/:providerId"
	| "/sso/saml2/sp/acs/:providerId";

export interface OwnedProjectSsoOptions extends ProjectSsoAdmission {
	database: Pool;
	project: Pick<Project, "schemaName" | "slug">;
	baseURL: string;
	basePath: string;
	trustedOrigins: readonly string[];
	/** The canonical registered application origin for signed SDK OIDC callbacks. */
	sdkOrigin?: string;
	signingSecret: string;
	tokenKeys?: LegacyMfaKeys;
	defaultErrorURL: string;
	signUpEnabled: boolean;
	emailAliases?: Pick<OwnedProjectEmailAliases, "reserved">;
	/** The generated SP subset uses the selected transport's ACS for every request. */
	saml?: boolean | "generated-sp" | "encrypted-fixture";
	customSamlTransport?: ProjectCustomSamlTransport;
	encryptedSamlFixture?: ProjectEncryptedSamlFixtureAdmission;
	encryptedSamlApproval?: ProjectEncryptedSamlApproval;
	/** Observe the admitted browser's expired primary before consuming the provider proof. */
	cleanupExpiredPrimary?(
		request: Request,
		path: ProjectEnterpriseCallbackPath,
	): Promise<void>;
	/** Session/MFA admission runs on the same client as the exact account and directory binding. */
	complete(
		client: PoolClient,
		input: {
			request: Request;
			user: ProjectUser;
			providerId: string;
			destination: string;
			managed: boolean;
			registered: boolean;
			protocol?: "saml";
		},
	): Promise<Response>;
	/** Deployment-owned transport for approved IdPs, or an isolated fixture network. */
	fetch?: SsoFetch;
	resolvePrivateKey?: ProjectSsoKeyResolver;
}

function tokenExpiry(value: unknown) {
	return typeof value === "number" &&
		Number.isFinite(value) &&
		value > 0 &&
		value <= 315_576_000
		? new Date(Date.now() + value * 1000)
		: undefined;
}

export function allowedSsoDestination(
	value: string,
	base: string,
	origins: ReadonlySet<string>,
) {
	if (
		!value ||
		unsafeURL.test(value) ||
		value.startsWith("//") ||
		!(value.startsWith("/") || /^https?:\/\//i.test(value))
	)
		return null;
	try {
		const url = new URL(value, base);
		return origins.has(url.origin) && !url.username && !url.password
			? url
			: null;
	} catch {
		return null;
	}
}

function json(body: unknown, status: number, headers = new Headers()) {
	headers.set("cache-control", "no-store");
	return Response.json(body, { status, headers });
}

/** Configured project enterprise sign-in against the realm’s existing provider and account records. */
export function createOwnedProjectSso(options: OwnedProjectSsoOptions) {
	const origin = projectOrigin.parse(options.baseURL);
	const platform = options.project.schemaName === "public";
	const slug = platform ? "platform" : projectSlug.parse(options.project.slug);
	const cookiePrefix = platform ? "better-auth" : `allauth_project_${slug}`;
	const origins = new Set([
		origin,
		...options.trustedOrigins.map((item) => projectOrigin.parse(item)),
	]);
	const defaultError = allowedSsoDestination(
		options.defaultErrorURL,
		origin,
		origins,
	);
	if (
		!defaultError ||
		!["/api/auth", `/api/projects/${slug}/auth`].includes(options.basePath) ||
		options.signingSecret.length < 32
	)
		throw new Error("Invalid project SSO configuration.");
	const secure = origin.startsWith("https:");
	const cookie = `${secure ? "__Secure-" : ""}${cookiePrefix}.state`;
	const attributes = `Path=/; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
	const store = createProjectSsoStore(
		options.database,
		options.project.schemaName,
		options.tokenKeys ?? { secret: options.signingSecret },
		options.emailAliases,
	);
	const saml =
		options.saml &&
		createOwnedProjectSaml({
			origin,
			basePath: options.basePath,
			cookieName: `${secure ? "__Secure-" : ""}${cookiePrefix}.relay_state`,
			cookieAttributes: attributes,
			signingSecret: options.signingSecret,
			signUpEnabled: options.signUpEnabled,
			generatedSPOnly: options.saml === "generated-sp",
			customTransport: options.customSamlTransport,
			encryptedApproval: options.encryptedSamlApproval,
			allowEncrypted: (provider) =>
				options.saml === "encrypted-fixture" ||
				allowsEncryptedSamlFixtureProvider(
					options.encryptedSamlFixture,
					options.project.schemaName,
					provider,
				),
			defaultError,
			store,
			allowedReturn: (value) => allowedSsoDestination(value, origin, origins),
			cleanupExpiredPrimary: options.cleanupExpiredPrimary,
			complete: options.complete,
			profilePolicy: options,
		});
	const network: SsoFetch = (input, init) =>
		(options.fetch ?? fetchPublicSsoEndpoint)(input, {
			...init,
			redirect: "error",
		});
	const redirectURI = (providerId: string, sdkOrigin?: string) =>
		`${sdkOrigin ? `${sdkOrigin}/api/allauth` : `${origin}${options.basePath}`}/sso/callback/${providerId}`;

	// prepareProjectAuthentication verifies signed requests and removes unsigned
	// proxy assertions before dispatch. Hosted and platform callbacks stay native.
	function signedApp(request: Request, candidate: string) {
		return (
			!platform &&
			options.basePath === `/api/projects/${slug}/auth` &&
			candidate === options.sdkOrigin &&
			candidate !== origin &&
			origins.has(candidate) &&
			request.headers.get("origin") === candidate &&
			request.headers.get("allauth-proxy-origin") === candidate &&
			!!request.headers.get("allauth-proxy-signature")
		);
	}
	const resolvers = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

	function route(request: Request, path: string) {
		const url = new URL(request.url);
		return url.origin === origin &&
			url.pathname === `${options.basePath}${path}` &&
			!request.headers.has("authorization")
			? url
			: null;
	}

	function finish(response: Response) {
		const headers = new Headers(response.headers);
		headers.append("set-cookie", `${cookie}=; Max-Age=0; ${attributes}`);
		headers.set("cache-control", "no-store");
		headers.set("referrer-policy", "no-referrer");
		return new Response(response.body, { status: response.status, headers });
	}

	function failure(
		code: string,
		flow?: SsoState,
		clear = false,
		auditCode = code,
	) {
		const description = ssoPolicyErrorDescription(code);
		const target =
			(flow?.errorURL &&
				allowedSsoDestination(flow.errorURL, origin, origins)) ||
			(!description &&
				flow &&
				allowedSsoDestination(flow.callbackURL, origin, origins)) ||
			new URL(defaultError!.href);
		target.searchParams.set("error", code);
		if (description) target.searchParams.set("error_description", description);
		const response = new Response(null, {
			status: 302,
			headers: {
				location: target.href,
				"cache-control": "no-store",
				"referrer-policy": "no-referrer",
			},
		});
		return markOwnedCallbackFailure(
			clear ? finish(response) : response,
			auditCode,
		);
	}

	function selectProvider(body: OwnedProjectSsoInput) {
		return store.selectProvider({
			providerId: body.providerId,
			organizationSlug: body.organizationSlug,
			domain: body.domain || body.email?.split("@")[1],
		});
	}

	async function verifyEncryptedSamlStart(input: OwnedProjectSsoInput) {
		const approval = options.encryptedSamlApproval;
		if (!approval) return true;
		const provider = await selectProvider(input);
		if (
			provider?.providerId !== approval.providerId &&
			input.providerId !== approval.providerId
		)
			return true;
		return Boolean(
			saml && provider && (await saml.approvalIsCurrent(provider)),
		);
	}

	async function verifyEncryptedSamlCallback(
		request: Request,
		providerId: string,
	) {
		const approval = options.encryptedSamlApproval;
		if (approval?.providerId !== providerId) return true;
		if (!saml || request.url !== approval.receiver) return false;
		const provider = await store.getProvider(providerId);
		return Boolean(provider && (await saml.approvalIsCurrent(provider)));
	}

	async function start(request: Request, input: OwnedProjectSsoInput) {
		const caller = request.headers.get("origin");
		if (
			request.method !== "POST" ||
			!route(request, "/sign-in/sso") ||
			!caller ||
			!origins.has(caller) ||
			request.headers.get("sec-fetch-site") === "cross-site"
		)
			return json(
				{
					code: "FORBIDDEN",
					message: "This authentication request is not permitted.",
				},
				403,
			);
		const parsed = ownedProjectSsoInput.safeParse(input);
		if (!parsed.success)
			return json(
				{ code: "INVALID_BODY", message: "Invalid SSO sign-in request." },
				400,
			);
		const body = parsed.data;
		if (body.providerType === "saml" && !saml)
			return json(
				{
					code: "SSO_PROTOCOL_UNSUPPORTED",
					message: "This SSO protocol uses the existing service.",
				},
				501,
			);
		const destination = allowedSsoDestination(
			body.callbackURL ?? origin,
			caller,
			origins,
		);
		const newUser =
			body.newUserCallbackURL === undefined
				? undefined
				: allowedSsoDestination(body.newUserCallbackURL, caller, origins);
		const error =
			body.errorCallbackURL === undefined
				? undefined
				: allowedSsoDestination(body.errorCallbackURL, caller, origins);
		if (
			!destination ||
			newUser === null ||
			error === null ||
			(body.sdkProxy &&
				(body.providerType !== "oidc" ||
					!signedApp(request, caller) ||
					destination.origin !== caller ||
					(newUser && newUser.origin !== caller) ||
					(error && error.origin !== caller)))
		)
			return json(
				{
					code: "FORBIDDEN",
					message: "This authentication destination is not permitted.",
				},
				403,
			);
		const provider = await selectProvider(body);
		if (!provider)
			return json(
				{
					code: "PROVIDER_NOT_FOUND",
					message: "No verified OIDC provider found.",
				},
				404,
			);
		if (
			body.providerType === "saml" ||
			(body.providerType !== "oidc" && !provider.oidcConfig)
		) {
			if (!provider.samlConfig || !saml)
				return json(
					{
						code: "SSO_PROTOCOL_UNSUPPORTED",
						message: "This SSO protocol uses the existing service.",
					},
					501,
				);
			if (body.additionalParams)
				return json(
					{
						message:
							"additionalParams is not supported for SAML providers; the SAML AuthnRequest is signed and cannot carry caller-supplied query parameters.",
					},
					400,
				);
			if (body.callbackURL === undefined)
				return json(
					{ code: "BAD_REQUEST", message: "callbackURL is required" },
					400,
				);
			return saml.start(provider, {
				callbackURL:
					provider.samlConfig.idpInitiatedCallbackUrl &&
					body.callbackURL.startsWith("/")
						? body.callbackURL
						: destination.href,
				newUserURL: newUser?.href,
				errorURL: error?.href,
				requestSignUp: body.requestSignUp,
			});
		}
		if (
			!provider.oidcConfig ||
			provider.providerId === options.encryptedSamlFixture?.providerId ||
			provider.providerId === options.encryptedSamlApproval?.providerId
		)
			return json(
				{
					code: "INVALID_OIDC_CONFIGURATION",
					message: "OIDC provider is not configured.",
				},
				400,
			);
		try {
			const { config, metadata } = await resolveProjectOidc(
				provider,
				network,
				origins,
			);
			const state = oauth.generateRandomState();
			const verifier = oauth.generateRandomCodeVerifier();
			const nonce = oauth.generateRandomNonce();
			const authorization = new URL(metadata.authorization_endpoint);
			const scopes = body.scopes ?? config.scopes ?? defaultScopes;
			if (!scopes.includes("openid")) throw new Error("OpenID scope required.");
			for (const [name, value] of Object.entries({
				client_id: config.clientId,
				redirect_uri: redirectURI(
					provider.providerId,
					body.sdkProxy ? caller : undefined,
				),
				response_type: "code",
				scope: scopes.join(" "),
				state,
				nonce,
			}))
				authorization.searchParams.set(name, value);
			if (config.pkce) {
				authorization.searchParams.set(
					"code_challenge",
					await oauth.calculatePKCECodeChallenge(verifier),
				);
				authorization.searchParams.set("code_challenge_method", "S256");
			}
			const loginHint = body.loginHint || body.email;
			if (loginHint) authorization.searchParams.set("login_hint", loginHint);
			setProjectAdditionalAuthorizationParams(
				authorization,
				body.additionalParams,
			);
			await store.issue(state, {
				callbackURL: destination.href,
				newUserURL: newUser?.href,
				errorURL: error?.href,
				codeVerifier: verifier,
				idTokenNonce: nonce,
				requestSignUp: body.requestSignUp,
				serverContext: {
					ssoProviderReference: ssoProviderReference(provider),
					...(body.sdkProxy && { sdkOrigin: caller }),
				},
			});
			const signature = createHmac("sha256", options.signingSecret)
				.update(state)
				.digest("base64");
			return json(
				{ url: authorization.href, redirect: true },
				200,
				new Headers({
					"set-cookie": `${cookie}=${encodeURIComponent(`${state}.${signature}`)}; Max-Age=600; ${attributes}`,
				}),
			);
		} catch {
			return json(
				{
					code: "INVALID_OIDC_CONFIGURATION",
					message: "Enterprise sign-in is unavailable.",
				},
				400,
			);
		}
	}

	async function exchange(
		url: URL,
		state: string,
		flow: SsoState,
		provider: SsoProvider,
	): Promise<SsoIdentity | { error: string; providerResponse?: true }> {
		const resolved = await resolveProjectOidc(provider, network, origins);
		const { config, metadata } = resolved;
		const client: oauth.Client = { client_id: config.clientId };
		let query: URLSearchParams;
		try {
			query = oauth.validateAuthResponse(metadata, client, url, state);
		} catch (error) {
			if (
				error instanceof oauth.AuthorizationResponseError &&
				authorizationErrorCodes.has(error.error) &&
				!authorizationResultFields.some((field) => error.cause.has(field))
			)
				return { error: error.error, providerResponse: true };
			throw error;
		}
		if (!query.get("code")) return { error: "invalid_request" };
		const auth = await projectOidcClientAuth(
			resolved,
			provider.providerId,
			options.resolvePrivateKey,
		);
		const requestOptions = {
			[oauth.customFetch]: network,
			signal: AbortSignal.timeout(8000),
		};
		const response = await oauth.authorizationCodeGrantRequest(
			metadata,
			client,
			auth,
			query,
			redirectURI(provider.providerId, flow.serverContext.sdkOrigin),
			config.pkce ? flow.codeVerifier : oauth.nopkce, // cspell:ignore nopkce
			requestOptions,
		);
		const tokens = await oauth.processAuthorizationCodeResponse(
			metadata,
			client,
			response,
			{
				requireIdToken: true,
				expectedNonce: flow.idTokenNonce ?? oauth.expectNoNonce,
			},
		);
		if (!tokens.id_token || tokens.token_type !== "bearer")
			throw new Error("Enterprise identity token is missing.");
		const jwksURI = metadata.jwks_uri;
		let jwks = resolvers.get(jwksURI);
		if (!jwks) {
			if (resolvers.size >= 16) resolvers.clear();
			jwks = createRemoteJWKSet(new URL(jwksURI), {
				[joseFetch]: network,
				timeoutDuration: 8000,
			});
			resolvers.set(jwksURI, jwks);
		}
		const { payload } = await jwtVerify(tokens.id_token, jwks, {
			issuer: provider.issuer,
			audience: config.clientId,
			algorithms,
			requiredClaims: ["sub", "exp", "iat"],
		});
		if (
			!payload.sub ||
			payload.sub.length > 512 ||
			(((Array.isArray(payload.aud) && payload.aud.length > 1) ||
				payload.azp !== undefined) &&
				payload.azp !== config.clientId)
		)
			throw new Error("Enterprise identity binding is invalid.");
		const profile = metadata.userinfo_endpoint
			? await oauth.processUserInfoResponse(
					metadata,
					client,
					payload.sub,
					await oauth.userInfoRequest(
						metadata,
						client,
						tokens.access_token,
						requestOptions,
					),
				)
			: payload;
		const email = z
			.email()
			.max(320)
			.parse(profile[config.mapping?.email ?? "email"])
			.toLowerCase();
		const name = profile[config.mapping?.name ?? "name"];
		let image: string | undefined;
		const picture = profile[config.mapping?.image ?? "picture"];
		if (typeof picture === "string") {
			try {
				const parsed = ssoHttpsUrl(picture);
				if (!validAvatarPath(parsed.pathname)) image = parsed.href;
			} catch {
				/* Optional profile image. */
			}
		}
		return {
			subject: payload.sub,
			email,
			name: typeof name === "string" ? name.slice(0, 256) : "",
			image,
			accessToken: tokens.access_token,
			idToken: tokens.id_token,
			refreshToken: tokens.refresh_token,
			accessTokenExpiresAt: tokenExpiry(tokens.expires_in),
			refreshTokenExpiresAt: tokenExpiry(tokens.refresh_token_expires_in),
			scope: tokens.scope?.split(/\s+/).filter(Boolean).join(","),
		};
	}

	async function callback(request: Request, providerId: string) {
		const url =
			route(request, `/sso/callback/${providerId}`) ??
			(platform ? route(request, "/sso/callback") : null);
		if (
			request.method !== "GET" ||
			!url ||
			providerId === options.encryptedSamlFixture?.providerId ||
			providerId === options.encryptedSamlApproval?.providerId ||
			!ssoProviderId.safeParse(providerId).success
		)
			return failure("invalid_request");
		await options.cleanupExpiredPrimary?.(request, "/sso/callback/:providerId");
		const states = url.searchParams.getAll("state");
		const state = states.length === 1 ? states[0] : undefined;
		if (
			!state ||
			!/^[A-Za-z0-9_-]{32,128}$/.test(state) ||
			readLegacySessionCookie(
				request.headers,
				cookie,
				options.signingSecret,
			) !== state
		)
			return failure(
				"state_mismatch",
				undefined,
				false,
				states.length <= 1 && !state ? "state_not_found" : "state_mismatch",
			);
		let flow: SsoState | null = null;
		try {
			flow = await store.consume(state, providerId);
			if (!flow) return failure("invalid_state", undefined, true);
			if (
				flow.serverContext.sdkOrigin &&
				!signedApp(request, flow.serverContext.sdkOrigin)
			)
				return failure("invalid_state", undefined, true);
			const destination = allowedSsoDestination(
				flow.callbackURL,
				origin,
				origins,
			);
			const welcome =
				flow.newUserURL === undefined
					? undefined
					: allowedSsoDestination(flow.newUserURL, origin, origins);
			if (!destination || welcome === null)
				return failure("invalid_state", flow, true);
			const reference = flow.serverContext.ssoProviderReference;
			const provider = await store.getProvider(providerId);
			if (!provider?.oidcConfig || !sameSsoProvider(provider, reference))
				return failure("invalid_state", flow, true);
			let identity: Awaited<ReturnType<typeof exchange>>;
			try {
				identity = await exchange(url, state, flow, provider);
			} catch {
				return failure("invalid_provider", flow, true);
			}
			if ("error" in identity)
				return failure(
					identity.error,
					flow,
					true,
					identity.providerResponse ? "AUTHENTICATION_FAILED" : identity.error,
				);
			let rejection = "internal_server_error";
			const abort = Symbol("project SSO admission rejected");
			try {
				const result = await store.transaction(async (client) => {
					const current = await store.getProvider(providerId, client);
					if (!current?.oidcConfig || !sameSsoProvider(current, reference)) {
						rejection = "invalid_state";
						throw abort;
					}
					const { state: admission, denyProfile } = createSsoProfileAdmission(
						options,
						client,
						request,
					);
					try {
						const linked = await store.bind(
							client,
							current,
							identity,
							options.signUpEnabled,
							"oidc",
							denyProfile,
						);
						if (typeof linked === "string") {
							if (admission.commitDenial) return linked;
							rejection = linked;
							throw abort;
						}
						const response = await options.complete(client, {
							request,
							...linked,
							providerId,
							destination: ((linked.registered && welcome) || destination).href,
						});
						if (response.status >= 400) {
							rejection = await ssoSessionErrorCode(response);
							throw abort;
						}
						return response;
					} catch (error) {
						if (!admission.rollback) throw error;
						await admission.rollback();
						return error === abort ? rejection : "internal_server_error";
					}
				});
				return typeof result === "string"
					? failure(result, flow, true)
					: finish(result);
			} catch (error) {
				if (error !== abort) throw error;
				return failure(rejection, flow, true);
			}
		} catch {
			return failure("internal_server_error", flow ?? undefined, true);
		}
	}

	async function samlCallback(request: Request, providerId: string) {
		if (!saml)
			return json(
				{
					code: "SSO_PROTOCOL_UNSUPPORTED",
					message: "This SSO protocol uses the existing service.",
				},
				501,
			);
		if (
			request.method !== "POST" ||
			!ssoProviderId.safeParse(providerId).success ||
			!route(request, `/sso/saml2/sp/acs/${providerId}`)
		)
			return json(
				{ code: "INVALID_REQUEST", message: "Invalid SAML callback." },
				400,
			);
		return saml.callback(request, providerId);
	}

	return {
		start,
		callback,
		samlCallback,
		verifyEncryptedSamlStart,
		verifyEncryptedSamlCallback,
	};
}
