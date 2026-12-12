import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import {
	agentReplayBridgeIdSetting,
	developmentAgentReplayBridgeIdsSetting,
	productionAgentReplayBridgeIdsSetting,
	protectedAgentReplayBridgeIdsSetting,
	readProjectAgentReplayBridgeIds,
} from "../../scripts/project-agent-replay-evidence.mjs";
import {
	developmentProjectEngineRevisionsSetting,
	productionProjectEngineRevisionsSetting,
	protectedProjectEngineRevisionsSetting,
	readProjectEngineRevisions,
} from "../../scripts/project-engine-rollout-selection.mjs";
import { lockProjectSettings } from "../auth-policy/serialization";
import { defaultApplicationBranding } from "../branding/validation";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import type { ControlPrincipal } from "../control/types";
import { domainDefaults } from "../domains/validation";
import { httpError } from "../http-error";
import {
	dropEmptyApplicationRealm,
	emptyApplicationRealm,
} from "../projects/empty-application-realm";
import { internalProjectEngineIdSetting } from "../projects/project-engine-internal-selection";
import type { Project } from "../projects/registry";
import { requireWorkspaceActor } from "./authorization";
import { workspaceAudit, workspaceTransaction } from "./repository";

const targetSchema = z.strictObject({
	workspaceId: z.uuid(),
	applicationId: z.uuid(),
});
const confirmationSchema = z.strictObject({
	confirmation: z.string().min(1).max(100),
	revision: z.string().regex(/^[0-9a-f]{64}$/),
});
type Target = z.infer<typeof targetSchema>;
const changed = () =>
	httpError("CONFLICT", {
		message: "This application changed. Close the panel and check it again.",
	});

async function requireOwner(
	client: PoolClient,
	principal: ControlPrincipal,
	target: Target,
	env: AuthEnvironment,
	lock: boolean,
) {
	const actor = await requireWorkspaceActor(
		principal,
		target.workspaceId,
		env,
		{ database: client, lock },
	);
	// A global administrator can also own a workspace. Their platform role
	// alone must never stand in for an actual owner membership.
	const membership = await client.query(
		`SELECT 1 FROM public."allauthWorkspaceMember" m
		 WHERE m."workspaceId"=$1 AND m."userId"=$2 AND m.role='owner'${lock ? " FOR UPDATE" : ""}`,
		[target.workspaceId, principal.user.id],
	);
	if (actor.workspace.protected || !membership.rowCount)
		throw httpError("FORBIDDEN");
}

async function environments(client: PoolClient, target: Target, lock: boolean) {
	const { rows } = await client.query<Project>(
		`SELECT * FROM public."allauthProject" WHERE "workspaceId"=$1 AND "applicationId"=$2 ORDER BY id${lock ? " FOR UPDATE" : ""}`,
		[target.workspaceId, target.applicationId],
	);
	if (!rows.length)
		throw httpError("NOT_FOUND", { message: "Application not found." });
	if (rows.length > 2 || !rows.some((p) => p.id === p.applicationId))
		throw changed();
	return rows;
}

const deploymentSettings = [
	[
		"production",
		productionProjectEngineRevisionsSetting,
		productionAgentReplayBridgeIdsSetting,
	],
	[
		"development",
		developmentProjectEngineRevisionsSetting,
		developmentAgentReplayBridgeIdsSetting,
	],
	[
		"protected",
		protectedProjectEngineRevisionsSetting,
		protectedAgentReplayBridgeIdsSetting,
	],
] as const;

function configuredExternally(project: Project, env: AuthEnvironment) {
	// Readiness requires every selected environment to stay registered. Recheck
	// on confirmation since the deployment can change after the preview.
	if (
		[internalProjectEngineIdSetting, agentReplayBridgeIdSetting].some(
			(key) => setting(env, key).trim() === project.id,
		)
	)
		return true;
	try {
		for (const [scope, revisions, bridges] of deploymentSettings) {
			if (
				readProjectEngineRevisions(setting(env, revisions), scope).has(
					project.id,
				) ||
				readProjectAgentReplayBridgeIds(setting(env, bridges), scope).has(
					project.id,
				)
			)
				return true;
		}
	} catch {
		// An invalid selection cannot establish that this application is unused.
		return true;
	}
	const prefix = `ALLAUTH_PROJECT_${project.slug.replaceAll("-", "_").toUpperCase()}_`;
	if (
		[
			"EMAIL_ALIASES",
			"EMAIL_PROVIDER",
			"EMAIL_FROM",
			"EMAIL_FROM_NAME",
			"RESEND_API_KEY",
		].some((field) => setting(env, prefix + field).trim())
	)
		return true;
	return ["APPLE_PROVIDERS", "MICROSOFT_PROVIDERS", "NATIVE_PASSKEYS"].some(
		(field) => {
			const raw = setting(env, `ALLAUTH_PROJECT_${field}`).trim();
			if (!raw) return false;
			try {
				const parsed: unknown = JSON.parse(raw);
				return (
					!parsed ||
					typeof parsed !== "object" ||
					Array.isArray(parsed) ||
					Object.hasOwn(parsed, project.slug)
				);
			} catch {
				return true;
			}
		},
	);
}

// Only the untouched OAuth client created by createWorkspaceBroker is scaffolding.
// Legacy metadata may be a JSON string. Require exact workspace and slug binding.
async function unusedBroker(
	client: PoolClient,
	project: Project,
	env: AuthEnvironment,
	lock: boolean,
) {
	const defaults = domainDefaults(project.slug, env);
	const redirects = [
		...project.origins.map(
			(origin) => `${origin}/api/allauth/callback/allauth`,
		),
		...(defaults
			? [defaults.accounts, defaults.frontendApi].map(
					(origin) => `${origin}/api/auth/callback/allauth`,
				)
			: []),
	];
	// Earlier direct self-hosts registered this exact extra pair. Recognize
	// untouched scaffolding only here, without registering these addresses.
	const legacy = defaults
		? null
		: [
				...redirects,
				...["accounts", "api"].map(
					(kind) =>
						`https://${project.slug}-${kind}.allauth.co/api/auth/callback/allauth`,
				),
			];
	const local =
		project.environment === "development" &&
		project.origins.some((origin) => origin.startsWith("http:"));
	const broker = await client.query(
		`SELECT 1 FROM public."oauthClient" c WHERE c."clientId"=$1 AND c."referenceId"='allauth:platform'
		 AND c."userId" IS NULL AND c.name=$2 AND (c."redirectUris"=$3::jsonb OR c."redirectUris"=$5::jsonb)
		 AND c."requirePKCE" IS TRUE AND c."tokenEndpointAuthMethod"='client_secret_basic'
		 AND c."grantTypes"='["authorization_code"]'::jsonb AND c."responseTypes"='["code"]'::jsonb
		 AND c."scopes"='["openid","profile","email"]'::jsonb AND c."updatedAt"=c."createdAt"
		 AND (CASE WHEN jsonb_typeof(c.metadata)='string' THEN (c.metadata #>> '{}')::jsonb ELSE c.metadata END)=$4::jsonb
		 ${lock ? "FOR UPDATE" : ""}`,
		[
			project.brokerClientId,
			`${project.name} identity connection`,
			JSON.stringify(redirects),
			JSON.stringify({
				allauthProjectBroker: project.slug,
				allauthWorkspaceId: project.workspaceId,
				allauthAllowLocalhost: local,
			}),
			legacy && JSON.stringify(legacy),
		],
	);
	if (!broker.rowCount) return false;
	const usage = await client.query(
		`SELECT 1 WHERE
		 EXISTS (SELECT 1 FROM public."allauthProject" WHERE "brokerClientId"=$1 AND id<>$2)
		 OR EXISTS (SELECT 1 FROM public."oauthClientResource" WHERE "clientId"=$1)
		 OR EXISTS (SELECT 1 FROM public."oauthAccessToken" WHERE "clientId"=$1)
		 OR EXISTS (SELECT 1 FROM public."oauthRefreshToken" WHERE "clientId"=$1)
		 OR EXISTS (SELECT 1 FROM public."oauthConsent" WHERE "clientId"=$1)
		 OR EXISTS (SELECT 1 FROM public."deviceCode" WHERE "oauthClientId"=$1 OR "clientId"=$1)
		 OR EXISTS (SELECT 1 FROM public.verification WHERE strpos(value,$1)>0)
		 OR EXISTS (SELECT 1 FROM public."allauthEvent" WHERE ("clientId"=$1 OR "targetId"=$1)
			AND metadata->>'path' IS DISTINCT FROM '/admin/oauth2/create-client')`,
		[project.brokerClientId, project.id],
	);
	return usage.rowCount === 0;
}

async function blocker(
	client: PoolClient,
	projects: Project[],
	selected: Project,
	env: AuthEnvironment,
	lock: boolean,
) {
	// Custom foreign keys can remove or rewrite rows outside the tenant even
	// when DROP SCHEMA RESTRICT is used. Allow only known, checked dependants.
	const dependency = await client.query(`
		SELECT 1 FROM pg_catalog.pg_constraint fk
		JOIN pg_catalog.pg_class source ON source.oid=fk.conrelid
		WHERE fk.contype='f' AND fk.confdeltype IN ('c','n','d')
		 AND fk.confrelid IN ('public."allauthProject"'::regclass,'public."oauthClient"'::regclass,
		   'public."allauthProjectEngineWriter"'::regclass,'public."allauthProjectEngineProduction"'::regclass,
		   'public."allauthProjectEngineDevelopment"'::regclass,'public."allauthApplicationBranding"'::regclass)
		 AND (source.relnamespace <> 'public'::regnamespace OR source.relname NOT IN
		  ('allauthProjectEngineWriter','allauthProjectEngineProduction','allauthProjectEngineDevelopment',
		   'allauthProjectGoogleProvider','allauthProjectBackendCredential','allauthSdkVersionObservation',
		   'allauthTenantIntegration','allauthWorkspaceReportGrant','oauthClientResource','oauthRefreshToken','oauthAccessToken','oauthConsent'))
		LIMIT 1`);
	if (dependency.rowCount)
		return "An additional database dependency prevents safe removal.";
	const branding = await client.query<{ untouched: boolean }>(
		`SELECT version=0 AND branding=$3::jsonb AND "updatedBy" IS NULL AS untouched
		 FROM public."allauthApplicationBranding" WHERE "workspaceId"=$1 AND "applicationId"=$2 ${lock ? "FOR UPDATE" : ""}`,
		[
			selected.workspaceId,
			selected.applicationId,
			defaultApplicationBranding(selected.name),
		],
	);
	if (branding.rows.some((row) => !row.untouched))
		return "This application has saved branding or uploaded assets.";
	for (const project of projects) {
		const label =
			project.environment === "production" ? "Production" : "Development";
		const configured = await client.query(
			`SELECT 1 WHERE
			 EXISTS (SELECT 1 FROM public."allauthAuthConfiguration" WHERE id=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthProjectBackendCredential" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthProjectGoogleProvider" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthDomainPair" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthTenantIntegration" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthWorkspaceReportGrant" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthServicePolicy" WHERE "realmId"=$1)
			 OR EXISTS (SELECT 1 FROM public.oauth_integration WHERE "realmId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthSdkVersionObservation" WHERE "projectId"=$1)
			 OR EXISTS (SELECT 1 FROM public."allauthProject" WHERE id=$1 AND "createdAt"<>"updatedAt")
			 OR EXISTS (SELECT 1 FROM public."allauthAudit" WHERE "targetId"=$1 AND action<>'project.created')`,
			[project.id],
		);
		if (configured.rowCount || configuredExternally(project, env))
			return `${label} has settings, credentials, domains or recorded usage.`;
		if (!(await emptyApplicationRealm(client, project, lock)))
			return `${label} has data, activity or an unrecognised storage layout.`;
		if (!(await unusedBroker(client, project, env, lock)))
			return `${label} has an identity connection that cannot be safely removed.`;
	}
	return null;
}

async function preview(
	client: PoolClient,
	projects: Project[],
	env: AuthEnvironment,
	lock: boolean,
) {
	const selected =
		projects.find((project) => project.environment === "production") ??
		projects[0]!;
	const { name, applicationId, workspaceId } = selected;
	const environments = projects.map(({ id, environment, slug, updatedAt }) => ({
		id,
		environment,
		slug,
		updatedAt,
	}));
	const revision = createHash("sha256")
		.update(JSON.stringify([name, workspaceId, applicationId, environments]))
		.digest("hex");
	const blocked = await blocker(client, projects, selected, env, lock);
	return { workspaceId, applicationId, name, environments, revision, blocked };
}

/** Preview removal without changing the application or reserving a slug. */
export async function previewApplicationRemoval(
	principal: ControlPrincipal,
	input: Target,
	env: AuthEnvironment,
) {
	const target = targetSchema.parse(input);
	return workspaceTransaction(env, async (client) => {
		await client.query(
			"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
		);
		await requireOwner(client, principal, target, env, false);
		return preview(
			client,
			await environments(client, target, false),
			env,
			false,
		);
	});
}

/** Remove a wholly unused application. An uncertain dependency vetoes the entire transaction. */
export async function removeUnusedApplication(
	principal: ControlPrincipal,
	input: Target,
	body: unknown,
	env: AuthEnvironment,
) {
	const target = targetSchema.parse(input);
	const { revision, confirmation } = confirmationSchema.parse(body);
	try {
		return await workspaceTransaction(env, async (client) => {
			await client.query("SET LOCAL lock_timeout = '750ms'");
			await requireOwner(client, principal, target, env, false);
			const initial = await environments(client, target, false);
			// Coordinate with migrations, realm writers and settings
			// before taking the workspace lock used by environment provisioning.
			await client.query("SELECT pg_advisory_xact_lock_shared(661147372)");
			for (const project of initial) {
				await client.query(
					"SELECT pg_advisory_xact_lock(public.allauth_project_engine_admission_key($1))",
					[project.id],
				);
				await client.query(
					"SELECT pg_advisory_xact_lock(public.allauth_project_engine_writer_key($1))",
					[project.id],
				);
				await lockProjectSettings(client, project.id);
				await client.query(
					"SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
					[`allauth:project-origins:${project.slug}`],
				);
			}
			await client.query(
				'SELECT 1 FROM public."user" u JOIN public.session s ON s."userId"=u.id WHERE u.id=$1 AND s.id=$2 FOR SHARE OF u,s',
				[principal.user.id, principal.session.id],
			);
			await requireOwner(client, principal, target, env, true);
			const projects = await environments(client, target, true);
			if (
				projects.length !== initial.length ||
				projects.some((p, i) => p.id !== initial[i]?.id)
			)
				throw changed();
			const result = await preview(client, projects, env, true);
			if (revision !== result.revision || confirmation !== result.name)
				throw changed();
			if (result.blocked)
				throw httpError("CONFLICT", { message: result.blocked });
			for (const project of projects) {
				await dropEmptyApplicationRealm(client, project);
				await client.query(
					'INSERT INTO public."allauthRetiredProjectSlug" (slug) VALUES ($1)',
					[project.slug],
				);
				const removed = await client.query(
					'DELETE FROM public."allauthProject" WHERE id=$1 AND "workspaceId"=$2 AND "applicationId"=$3',
					[project.id, target.workspaceId, target.applicationId],
				);
				const broker = await client.query(
					'DELETE FROM public."oauthClient" WHERE "clientId"=$1',
					[project.brokerClientId],
				);
				if (removed.rowCount !== 1 || broker.rowCount !== 1) throw changed();
			}
			await client.query(
				'DELETE FROM public."allauthApplicationBranding" WHERE "workspaceId"=$1 AND "applicationId"=$2 AND version=0',
				[target.workspaceId, target.applicationId],
			);
			await workspaceAudit(
				client,
				principal.user.id,
				"application.removed",
				target.applicationId,
				target.workspaceId,
			);
			return { success: true };
		});
	} catch (error) {
		if (
			error &&
			typeof error === "object" &&
			"code" in error &&
			["2BP01", "23503", "55P03", "40P01", "42P01", "42883", "3F000"].includes(
				String(error.code),
			)
		)
			throw httpError("CONFLICT", {
				message: "Removal could not be verified. The application was kept.",
			});
		throw error;
	}
}
