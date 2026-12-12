import { authPolicyRepository } from "../auth-policy/storage";
import type { AuthEnvironment } from "../configuration";
import { approvedPreviewOrigins } from "../managed/oauth-documents";
import { readOAuth } from "../managed/oauth-storage";
import { providerReadiness } from "../managed/providers";
import type { ServiceScope } from "../managed/storage";
import {
	platformServiceScope,
	readServicePolicy,
	serviceUsage,
} from "../managed/storage";
import { readProjectAppleProvider } from "../project-providers/apple";
import { readProjectMicrosoftProvider } from "../project-providers/microsoft";
import { ownedSCIMCredentialHashVersion } from "../projects/owned-project-scim-managed-credentials";
import type { Project } from "../projects/registry";
import { projectRegistryPool } from "../projects/registry";
import { checkedProjectSchema } from "../projects/validation";
import { tenantSettings } from "../tenant-billing/settings";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import { featureInventory } from "./status";

/** Match the live phone endpoint, including disabled policy, provider readiness and current allowance. */
export async function managedCapabilities(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	scope: ServiceScope,
) {
	const { policy } = await readServicePolicy(db, scope.realmId);
	const ready = providerReadiness(env);
	const usage =
		policy.sms || policy.challenge
			? await serviceUsage(db, env, scope.workspaceId)
			: null;
	const challenge =
		policy.challenge && ready.challenge && !!usage?.challenge.available;
	return {
		sms:
			policy.sms &&
			ready.sms &&
			!!usage?.sms.available &&
			(!policy.challenge || challenge),
		challenge,
		smsEnabled: policy.sms,
		challengeEnabled: policy.challenge,
	};
}

type Registrations = {
	sso: boolean;
	scim: boolean;
	device: boolean;
	cimd: boolean;
};

/** Use one validated schema and return only existence flags for this realm. */
async function registrations(db: WorkspaceDatabase, project?: Project) {
	const schema = project ? checkedProjectSchema(project.schemaName) : "public";
	return (
		await db.query<Registrations>(
			`SELECT
		EXISTS (SELECT 1 FROM "${schema}"."ssoProvider" WHERE "domainVerified" IS TRUE
			AND ("oidcConfig" IS NOT NULL OR "samlConfig" IS NOT NULL)) AS sso,
		EXISTS (SELECT 1 FROM "${schema}"."scimManagedConnection" c
			JOIN "${schema}"."scimManagedCredential" k ON c.id=k."connectionRecordId"
			WHERE c.status='active' AND k.status='active' AND k."hashVersion"=$1 AND k."expiresAt">now()) AS scim,
		EXISTS (SELECT 1 FROM "${schema}"."oauthClient" WHERE disabled IS NOT TRUE AND
			"grantTypes" ? 'urn:ietf:params:oauth:grant-type:device_code') AS device,
		EXISTS (SELECT 1 FROM "${schema}"."oauthClient" WHERE disabled IS NOT TRUE
			AND "clientDiscoveryId"="clientId" AND "referenceId"='allauth:cimd') AS cimd`,
			[ownedSCIMCredentialHashVersion],
		)
	).rows[0]!;
}

/** Run only after the administrator's live console scope check. No credential values enter the page model. */
export async function runtimeInventory(
	env: AuthEnvironment,
	project?: Project,
	db: WorkspaceDatabase = projectRegistryPool(env),
) {
	const scope = project
		? { realmId: project.id, workspaceId: project.workspaceId }
		: platformServiceScope;
	const { policy } = await authPolicyRepository(db).read(scope.realmId);
	const services = await managedCapabilities(db, env, scope);
	const oauth = await readOAuth(db, scope.realmId);
	const active = await registrations(db, project);
	const selected = project
		? (
				await db.query<{ settings: unknown; google: boolean }>(
					`SELECT
		(SELECT settings FROM public."allauthTenantIntegration" WHERE "projectId"=$1) AS settings,
		EXISTS (SELECT 1 FROM public."allauthProjectGoogleProvider" WHERE "projectId"=$1 AND enabled
			AND length("clientId")>0 AND length("encryptedClientSecret")>0) AS google`,
					[project.id],
				)
			).rows[0]
		: null;
	const integration = selected?.settings
		? tenantSettings.parse(selected.settings)
		: null;
	const custom = !!oauth.policy.provider?.enabled;
	const preview =
		custom &&
		approvedPreviewOrigins(project ?? null).some((origin) =>
			oauth.policy.previews.includes(origin),
		);
	const direct =
		!!project &&
		(selected?.google ||
			!!readProjectAppleProvider(env, project.slug) ||
			!!readProjectMicrosoftProvider(env, project.slug));
	return featureInventory(env, {
		project: !!project,
		projectSlug: project?.slug,
		environment: project?.environment,
		policy,
		...services,
		...active,
		custom,
		preview,
		direct: !!direct,
		popup: oauth.policy.popup,
		billing: integration?.enabled ? integration.provider : null,
		dub: integration?.dub.enabled,
	});
}
