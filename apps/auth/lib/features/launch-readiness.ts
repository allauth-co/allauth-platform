import type { AuthPolicy } from "../auth-policy/policy";
import type { AuthEnvironment } from "../configuration";
import {
	authConfiguration,
	authOrigin,
	projectEmailEnvironment,
} from "../configuration";
import { listStoredActiveProjectHostnames } from "../domains/repository";
import { domainInfrastructure } from "../domains/validation";
import { emailConfigured } from "../email/send";
import { approvedPreviewOrigins } from "../managed/oauth-documents";
import type { readOAuth } from "../managed/oauth-storage";
import { providerOptions } from "../managed/oauth-storage";
import {
	googleClientId,
	googleClientSecret,
} from "../project-providers/google";
import {
	googleProviderCredentials,
	googleProviderRepository,
} from "../project-providers/repository";
import { checkProjectOidcConfiguration } from "../projects/owned-project-sso-oidc";
import type { StoredProjectSsoProvider } from "../projects/owned-project-sso-projection";
import { projectSsoProviderResponse } from "../projects/owned-project-sso-projection";
import type { Project } from "../projects/registry";
import { checkedProjectSchema, projectOrigin } from "../projects/validation";
import {
	mergeCredentials,
	readIntegration,
} from "../tenant-billing/configuration";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { managedCapabilities } from "./runtime-status";

export type LaunchCheck = {
	id: string;
	label: string;
	ready: boolean;
	action: string;
	area:
		| "configure"
		| "domains"
		| "integrations"
		| "organizations"
		| "setup-guide";
};

type ReadinessInput = {
	policy: AuthPolicy;
	services: Awaited<ReturnType<typeof managedCapabilities>>;
	oauth: Awaited<ReturnType<typeof readOAuth>> | null;
	googleEnabled: boolean;
	apple?: boolean | null;
	microsoft?: boolean | null;
	integrationsEnabled: boolean;
	scimActive: boolean;
	scimPending: boolean;
};

/** Use the same OIDC compatibility and SAML certificate readers as the local runtime. */
export function ssoLocallyConfigured(
	row: StoredProjectSsoProvider,
	now = Date.now(),
) {
	if (
		!row.domainVerified ||
		!row.domain ||
		!!row.oidcConfig === !!row.samlConfig
	)
		return false;
	try {
		if (row.oidcConfig) {
			checkProjectOidcConfiguration({
				issuer: row.issuer,
				oidcConfig: JSON.parse(row.oidcConfig),
			});
			return true;
		}
		const certificates = projectSsoProviderResponse(row, "").samlConfig
			?.certificate;
		return !!certificates?.some(
			(cert) =>
				cert.notBefore &&
				cert.notAfter &&
				Date.parse(cert.notBefore) <= now &&
				now < Date.parse(cert.notAfter),
		);
	} catch {
		return false;
	}
}

async function googleUsable(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Project,
) {
	const stored = await googleProviderRepository(db, env).read(project.id);
	try {
		const value = await googleProviderCredentials(stored, project.id, env);
		return (
			!!value &&
			!!value.clientId &&
			googleClientId.parse(value.clientId) === value.clientId &&
			!!value.clientSecret &&
			googleClientSecret.parse(value.clientSecret) === value.clientSecret
		);
	} catch {
		return false;
	}
}

async function integrationsUsable(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Project,
) {
	try {
		const integration = await readIntegration(db, env, project);
		if (!integration.settings.enabled && !integration.settings.dub.enabled)
			return false;
		// Reuse the save-time provider and environment checks on the stored settings only.
		mergeCredentials(
			integration,
			{
				version: integration.version,
				settings: integration.settings,
				secrets: {},
				usageKey: "keep",
				confirmProduction: true,
			},
			project,
		);
		return !(
			await db.query(
				'SELECT 1 FROM public."allauthTenantEvent" WHERE "projectId"=$1 AND "completedAt" IS NULL AND attempts>=8 LIMIT 1',
				[project.id],
			)
		).rows.length;
	} catch {
		return false;
	}
}

function approvedOrigin(origin: string, production: boolean) {
	if (!projectOrigin.safeParse(origin).success) return false;
	if (!production) return true;
	const url = new URL(origin);
	return (
		url.protocol === "https:" &&
		!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
	);
}

/** After a live manager check, reduce local configuration to fixed text and booleans. No network probes. */
export async function launchReadiness(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Project | undefined,
	input: ReadinessInput,
) {
	const { policy, services, oauth, googleEnabled, apple, microsoft } = input;
	const checks: LaunchCheck[] = [];
	function add(
		id: string,
		label: string,
		ready: boolean,
		area: LaunchCheck["area"],
		action: string,
	) {
		checks.push({ id, label, ready, area, action });
	}
	const platform = authConfiguration(env);
	const schema = project ? checkedProjectSchema(project.schemaName) : "public";
	const realm = project?.id ?? "platform";
	const origins = project ? [project.primaryOrigin, ...project.origins] : [];
	if (project) {
		const production = project.environment === "production";
		add(
			"origins",
			"Application origins",
			origins.every((origin) => approvedOrigin(origin, production)) &&
				approvedOrigin(authOrigin(env), production),
			"setup-guide",
			"Register exact app origins and use HTTPS for every production origin, including the authentication service.",
		);
		const pairs = (
			await db.query<{ total: number }>(
				'SELECT count(*)::int AS total FROM public."allauthDomainPair" WHERE "projectId"=$1 AND NOT deleting',
				[project.id],
			)
		).rows[0]!.total;
		if (pairs)
			add(
				"domains",
				"Custom domains",
				domainInfrastructure(env).configured &&
					(await listStoredActiveProjectHostnames(project.id, db)).length ===
						pairs * 2,
				"domains",
				"Complete DNS ownership, routing and TLS verification for both hosts of every domain.",
			);
	}
	const mail = emailConfigured(projectEmailEnvironment(env, project?.slug));
	if (policy.emailAndPasswordEnabled)
		add(
			"email",
			"Password recovery and verification",
			mail,
			"configure",
			"Configure transactional email for this environment and test password recovery.",
		);
	const google =
		project && googleEnabled ? await googleUsable(db, env, project) : false;
	if (project && googleEnabled)
		add(
			"google",
			"Google credentials",
			google,
			"configure",
			"Restore the environment’s Google web client and encrypted secret, then check its callback.",
		);
	if (apple !== undefined && apple !== false)
		add(
			"apple",
			"Apple credentials",
			!!apple,
			"configure",
			"Ask the operator to repair Apple sign-in settings for this environment.",
		);
	if (microsoft !== undefined && microsoft !== false)
		add(
			"microsoft",
			"Microsoft credentials",
			!!microsoft,
			"configure",
			"Ask the operator to repair Microsoft sign-in settings for this environment.",
		);
	let custom = false;
	if (!oauth || oauth.policy.provider?.enabled) {
		try {
			custom =
				!!oauth &&
				!!providerOptions(oauth, realm, env, authOrigin(env), project)
					.allauth_oidc?.clientSecret;
		} catch {
			custom = false;
		}
		add(
			"oidc",
			"Managed OpenID Connect",
			custom,
			"integrations",
			"Check issuer discovery and restore or rotate the client secret. Verify registered callbacks with the provider.",
		);
	}
	if (oauth?.policy.previews.length) {
		const eligible = approvedPreviewOrigins(project ?? null);
		add(
			"preview",
			"Preview callbacks",
			oauth.policy.previews.every((origin) => eligible.includes(origin)),
			"integrations",
			"Keep only registered Development preview origins and register their exact provider callbacks.",
		);
	}
	if (services.challengeEnabled)
		add(
			"challenge",
			"Bot protection",
			services.challenge,
			"integrations",
			"Check the challenge provider keys and available workspace allowance.",
		);
	if (services.smsEnabled)
		add(
			"sms",
			"Phone sign-in",
			services.sms,
			"integrations",
			"Check SMS credentials, workspace allowance and any required bot protection.",
		);
	const providers = (
		await db.query<StoredProjectSsoProvider>(
			`SELECT id,"providerId",issuer,domain,"domainVerified","organizationId","userId","oidcConfig","samlConfig"
		 FROM "${schema}"."ssoProvider" WHERE "oidcConfig" IS NOT NULL OR "samlConfig" IS NOT NULL ORDER BY id LIMIT 101`,
		)
	).rows;
	const sso = providers.map((row) => ssoLocallyConfigured(row));
	if (providers.length)
		add(
			"sso",
			project ? "Organization SSO" : "Platform SSO",
			providers.length <= 100 && sso.every(Boolean),
			"organizations",
			providers.length > 100
				? "Review SSO manually. This summary checks up to 100 providers."
				: "Verify each sign-in domain, OIDC client configuration or SAML certificate, then test an organization login.",
		);
	if (input.scimActive)
		add(
			"scim",
			"Directory provisioning",
			platform.scim && !input.scimPending,
			"organizations",
			"Check the SCIM hash secret, each directory’s verified provider binding and unexpired active credentials.",
		);
	if (project && input.integrationsEnabled)
		add(
			"billing",
			"Customer integrations",
			await integrationsUsable(db, env, project),
			"integrations",
			"Check the account mode, API and webhook credentials, and failed billing or attribution events.",
		);
	if (policy.mfaMode === "required") {
		const blocked = (
			await db.query(
				`SELECT 1 FROM "${schema}"."user" WHERE COALESCE(banned,false)=false AND COALESCE("directoryDisabled",false)=false AND (COALESCE("twoFactorEnabled",false)=false OR COALESCE("emailVerified",false)=false) LIMIT 1`,
			)
		).rows.length;
		add(
			"mfa",
			"Required MFA",
			!blocked,
			"configure",
			"Enroll active users in MFA and verify their email addresses before launch.",
		);
	}
	if (project && policy.supportAccess?.enabled) {
		const support = policy.supportAccess;
		const application = support.applicationInitiated;
		add(
			"support",
			"Support callbacks",
			project.origins.includes(new URL(support.callbackUrl).origin) &&
				(!application?.enabled ||
					(new URL(application.authorizeUrl).origin === project.primaryOrigin &&
						new URL(application.returnUrl).origin === project.primaryOrigin &&
						new URL(support.callbackUrl).hostname !==
							new URL(project.primaryOrigin).hostname)),
			"configure",
			"Register the support callback and use the primary app origin for authorization and return.",
		);
	}
	add(
		"signin",
		"Configured sign-in method",
		policy.emailAndPasswordEnabled ||
			custom ||
			services.sms ||
			sso.some(Boolean) ||
			google ||
			!!apple ||
			!!microsoft ||
			platform.google ||
			(!project && (platform.github || platform.microsoft)),
		"configure",
		"Enable password sign-in or configure a supported sign-in provider for this environment.",
	);
	return checks.sort((a, b) => Number(a.ready) - Number(b.ready));
}
