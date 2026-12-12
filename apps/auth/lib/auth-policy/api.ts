// cspell:words authorisation

import { isPlatformAdmin } from "../configuration";
import type { ControlPrincipal } from "../control/types";
import { httpError } from "../http-error";
import type { AuthPolicy, StoredAuthPolicy } from "./policy";
import { authPolicyUpdateSchema } from "./policy";
import { registrationPolicySchema } from "./registration";

export interface ConfigurationScope {
	type: "platform" | "project";
	id: string;
	name: string;
	slug?: string;
	schemaName: string;
	workspaceId?: string;
	origins?: string[];
	primaryOrigin?: string;
}
export interface ConfigurationProviders {
	oidc?: boolean;
	apple?: boolean;
	google: boolean;
	github: boolean;
	microsoft: boolean;
	email: boolean;
}
export interface ConfigurationDependencies {
	capabilities?: (
		scope: ConfigurationScope,
	) => Promise<{ sms: boolean; challenge: boolean; countryLookup?: boolean }>;
	origin: string;
	authorize: (
		headers: Headers,
		scope: ConfigurationScope,
	) => Promise<ControlPrincipal | null>;
	resolveScope: (project?: string) => Promise<ConfigurationScope>;
	read: (id: string) => Promise<StoredAuthPolicy>;
	update: (
		id: string,
		version: number,
		policy: AuthPolicy,
		actorId: string,
		scope: ConfigurationScope,
	) => Promise<StoredAuthPolicy>;
	providers: (
		scope: ConfigurationScope,
	) => ConfigurationProviders | Promise<ConfigurationProviders>;
	unenrolledUsers: (scope: ConfigurationScope) => Promise<number>;
	ownerCanLogin: (
		ownerId: string,
		policy: AuthPolicy,
		providers: ConfigurationProviders,
	) => Promise<boolean>;
	serializeWrite?: (
		scope: ConfigurationScope,
		actor: ControlPrincipal,
		work: (locked: ConfigurationDependencies) => Promise<Response>,
	) => Promise<Response>;
}
async function boundedBody(request: Request) {
	const declared = request.headers.get("content-length");
	if (declared && (!/^\d+$/.test(declared) || Number(declared) > 4096))
		throw httpError("PAYLOAD_TOO_LARGE");
	const reader = request.body?.getReader();
	if (!reader) throw httpError("BAD_REQUEST");
	const chunks: Uint8Array[] = [];
	let length = 0;
	try {
		for (;;) {
			const result = await reader.read();
			if (result.done) break;
			length += result.value.byteLength;
			if (length > 4096) {
				void reader.cancel().catch(() => {});
				throw httpError("PAYLOAD_TOO_LARGE");
			}
			chunks.push(result.value);
		}
	} finally {
		reader.releaseLock();
	}
	const bytes = new Uint8Array(length);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	try {
		return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
	} catch {
		throw httpError("BAD_REQUEST", {
			message: "Provide a valid settings document.",
		});
	}
}
async function configurationResponse(
	method: string,
	scope: ConfigurationScope,
	owner: ControlPrincipal,
	dependencies: ConfigurationDependencies,
	input?: ReturnType<typeof authPolicyUpdateSchema.parse>,
): Promise<Response> {
	const providers = await dependencies.providers(scope);
	const managed = await dependencies.capabilities?.(scope);
	let stored: StoredAuthPolicy;
	if (input) {
		if (input.policy.phoneAuthentication && scope.type !== "project")
			throw httpError("BAD_REQUEST", {
				message:
					"Phone registration and second-factor controls require an application project.",
			});
		if (
			input.policy.registration?.blockedCountries?.length &&
			!managed?.countryLookup
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Country rules require a readable local location database. Clear these rules or restore the database before saving.",
			});
		if (input.policy.registration && scope.type !== "project")
			throw httpError("BAD_REQUEST", {
				message:
					"Registration controls apply to application environments only.",
			});
		if (
			scope.type !== "project" &&
			(input.policy.accountSecurity || input.policy.sessionTasks)
		)
			throw httpError("BAD_REQUEST", {
				message: "Account controls require an application project.",
			});
		if (
			input.clearRegistration &&
			(input.policy.registration || scope.type !== "project")
		)
			throw httpError("BAD_REQUEST");
		if (
			scope.type === "project" &&
			(!input.policy.accountSecurity ||
				!input.policy.phoneAuthentication ||
				!input.policy.sessionTasks ||
				input.policy.accountSecurity.profileEmails === undefined ||
				(!input.clearRegistration &&
					(!input.policy.registration?.blockedCountries ||
						!input.policy.registration?.blockedNetworks)))
		) {
			// A legacy settings editor omits policies it does not yet understand.
			const existing = (await dependencies.read(scope.id)).policy;
			if (existing.phoneAuthentication && !input.policy.phoneAuthentication)
				input.policy.phoneAuthentication = existing.phoneAuthentication;
			if (existing.registration && input.policy.registration) {
				for (const key of ["blockedCountries", "blockedNetworks"] as const) {
					if (
						existing.registration[key]?.length &&
						!input.policy.registration[key]
					)
						input.policy.registration[key] = existing.registration[key];
				}
				if (
					!registrationPolicySchema.safeParse(input.policy.registration).success
				)
					throw httpError("BAD_REQUEST", {
						message: "The combined registration rules are too long.",
					});
			}
			if (existing.accountSecurity && !input.policy.accountSecurity)
				input.policy.accountSecurity = existing.accountSecurity;
			if (existing.sessionTasks && !input.policy.sessionTasks)
				input.policy.sessionTasks = existing.sessionTasks;
			if (
				existing.accountSecurity?.profileEmails &&
				input.policy.accountSecurity?.profileEmails === undefined
			)
				input.policy.accountSecurity = {
					...input.policy.accountSecurity,
					profileEmails: true,
				};
			if (
				existing.registration &&
				!input.policy.registration &&
				!input.clearRegistration
			) {
				if (!input.policy.requireEmailVerification)
					throw httpError("BAD_REQUEST", {
						message:
							"Turn off registration controls before disabling email verification.",
					});
				input.policy.registration = existing.registration;
			}
		}
		const phone = input.policy.phoneAuthentication;
		if (
			(phone?.phoneSignUp || phone?.smsSecondFactor) &&
			(!input.policy.requireEmailVerification ||
				!providers.email ||
				!managed?.sms)
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Configure email delivery, require verified email and enable SMS before using phone registration or a separate SMS factor.",
			});
		if (
			phone?.phoneSignUp &&
			(!input.policy.signUpEnabled || input.policy.mfaMode === "required")
		)
			throw httpError("BAD_REQUEST", {
				message: "Phone registration requires open sign-ups and optional MFA.",
			});
		if (
			(input.policy.sessionTasks?.requireMfaEnrollment ||
				input.policy.sessionTasks?.selectOrganization) &&
			!input.policy.requireEmailVerification
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Require verified email addresses before enabling sign-in tasks.",
			});
		if (
			input.policy.accountSecurity?.profileEmails &&
			(!input.policy.requireEmailVerification || !providers.email)
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Additional verified addresses require email delivery and required email verification.",
			});
		if (
			input.policy.accountSecurity?.verifyNewDevices &&
			(!input.policy.requireEmailVerification ||
				(!providers.email && input.policy.mfaMode !== "required"))
		)
			throw httpError("BAD_REQUEST", {
				message:
					"New device verification requires verified emails and either configured email delivery or required MFA.",
			});
		if (
			input.policy.supportAccess &&
			(scope.type !== "project" ||
				!scope.origins?.includes(
					new URL(input.policy.supportAccess.callbackUrl).origin,
				))
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Connected support requires a callback on one of this application's registered origins.",
			});
		const support = input.policy.supportAccess;
		const application = support?.applicationInitiated;
		if (
			application &&
			(scope.type !== "project" ||
				new URL(application.authorizeUrl).origin !== scope.primaryOrigin ||
				new URL(application.returnUrl).origin !== scope.primaryOrigin ||
				new URL(support!.callbackUrl).hostname ===
					new URL(scope.primaryOrigin!).hostname ||
				(application.enabled && !support!.enabled))
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Application support requires the fixed primary-app authorisation and return URLs and a separate registered support hostname.",
			});
		if (
			!input.policy.emailAndPasswordEnabled &&
			!providers.google &&
			!providers.apple &&
			!providers.github &&
			!providers.microsoft
		)
			throw httpError("BAD_REQUEST", {
				message: "Keep at least one configured sign-in method enabled.",
			});
		if (
			scope.type === "platform" &&
			!(await dependencies.ownerCanLogin(
				owner.user.id,
				input.policy,
				providers,
			))
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Keep a configured sign-in method linked to your administrator account.",
			});
		if (
			input.policy.mfaMode === "required" &&
			(await dependencies.unenrolledUsers(scope)) > 0
		)
			throw httpError("BAD_REQUEST", {
				message:
					"Enroll every active account in MFA before requiring it. New public sign-ups must remain disabled.",
			});
		stored = await dependencies.update(
			scope.id,
			input.version,
			input.policy,
			owner.user.id,
			scope,
		);
	} else if (method === "GET") stored = await dependencies.read(scope.id);
	else throw httpError("METHOD_NOT_ALLOWED");
	const {
		schemaName: _schemaName,
		origins: _origins,
		workspaceId: _workspaceId,
		...publicScope
	} = scope;
	return Response.json(
		{
			scope: publicScope,
			...stored,
			providers,
			capabilities: {
				passkeys: true,
				twoFactor: true,
				organizations: true,
				enterpriseSSO: true,
				sms: managed?.sms === true,
				challenge: managed?.challenge === true,
				countryLookup: managed?.countryLookup === true,
				requiredMFA: true,
				requiredMFANeedsEnrollment: true,
				verificationPolicyAppliesTo: "sign-in",
				accountSecurityRequiresVerifiedEmail: true,
				organizationCreationRequiresVerifiedEmail: true,
				sessionExpiryAppliesTo: "new-and-refreshed-sessions",
				providerConfiguration: "environment",
			},
		},
		{ headers: { "cache-control": "no-store", pragma: "no-cache" } },
	);
}
/** Root cookie authority is freshly checked against the selected workspace; platform settings additionally require a platform administrator. */
export function configurationHandler(dependencies: ConfigurationDependencies) {
	return async (request: Request): Promise<Response> => {
		if (request.headers.has("authorization")) throw httpError("FORBIDDEN");
		const scope = await dependencies.resolveScope(
			new URL(request.url).searchParams.get("project") || undefined,
		);
		const owner = await dependencies.authorize(request.headers, scope);
		if (!owner) throw httpError("UNAUTHORIZED");
		if (
			!owner.user.emailVerified ||
			owner.user.banned ||
			owner.session.impersonatedBy ||
			(scope.type === "platform" && !isPlatformAdmin(owner.user, owner.session))
		)
			throw httpError("FORBIDDEN");
		if (request.method !== "PATCH")
			return configurationResponse(request.method, scope, owner, dependencies);
		if (
			request.headers.get("origin") !== dependencies.origin ||
			request.headers.get("sec-fetch-site") === "cross-site"
		)
			throw httpError("FORBIDDEN");
		// Finish parsing before taking either the project writer lease or the settings lock.
		const input = authPolicyUpdateSchema.parse(await boundedBody(request));
		return dependencies.serializeWrite
			? dependencies.serializeWrite(scope, owner, (locked) =>
					configurationResponse(request.method, scope, owner, locked, input),
				)
			: configurationResponse(
					request.method,
					scope,
					owner,
					dependencies,
					input,
				);
	};
}
