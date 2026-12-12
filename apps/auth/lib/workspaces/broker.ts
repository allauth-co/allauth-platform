import type { PoolClient } from "pg";
import type { AuthEnvironment } from "../configuration";
import { authOrigin, validateRedirectUris } from "../configuration";
import type { ControlPrincipal } from "../control/types";
import { domainDefaults, domainInfrastructure } from "../domains/validation";
import { httpError } from "../http-error";
import { createPlatformIssuerStore } from "../platform-issuer-store";
import { createProjectIssuerClient } from "../projects/owned-project-issuer-client-writes";
import { recordIssuerMutation } from "../projects/owned-project-issuer-events";
import type { Project } from "../projects/registry";
import { projectRegistryPool } from "../projects/registry";
import type { ProjectInput } from "../projects/validation";
import { projectInput, projectOrigin } from "../projects/validation";
import { requireWorkspaceActor } from "./authorization";

/** Register the project's PKCE client in the same transaction as its realm. */
export async function createWorkspaceBroker(
	principal: ControlPrincipal,
	workspaceId: string,
	input: ProjectInput,
	env: AuthEnvironment,
	transaction?: PoolClient,
) {
	const value = projectInput.parse(input);
	if (value.workspaceId && value.workspaceId !== workspaceId)
		throw httpError("BAD_REQUEST", {
			message: "The application workspace must match the selected workspace.",
		});
	const origins = [...new Set([value.primaryOrigin, ...value.origins])];
	if (origins.includes(authOrigin(env)))
		throw httpError("BAD_REQUEST", { message: "Choose your app's origin." });
	const defaults = domainDefaults(value.slug, env);
	const allowLocalhost =
		(value.environment ??
			(value.primaryOrigin.startsWith("http:")
				? "development"
				: "production")) === "development" &&
		origins.some((origin) => origin.startsWith("http:"));
	const register = async (client: PoolClient) => {
		await requireWorkspaceActor(principal, workspaceId, env, {
			database: client,
			lock: true,
		});
		const created = await createProjectIssuerClient(
			client,
			{
				client_name: `${value.name} identity connection`,
				redirect_uris: [
					...origins.map((origin) => `${origin}/api/allauth/callback/allauth`),
					...(defaults
						? [defaults.accounts, defaults.frontendApi].map(
								(origin) => `${origin}/api/auth/callback/allauth`,
							)
						: []),
				],
				application_type: allowLocalhost ? "native" : "web",
				token_endpoint_auth_method: "client_secret_basic",
				grant_types: ["authorization_code"],
				response_types: ["code"],
				scope: "openid profile email",
				require_pkce: true,
			},
			new Set(origins),
			"allauth:platform",
			allowLocalhost,
		);
		if (!created.secret)
			throw new Error("The application broker secret is unavailable.");
		await client.query(
			'UPDATE public."oauthClient" SET "skipConsent"=false, metadata=$2 WHERE "clientId"=$1',
			[
				created.clientId,
				JSON.stringify({
					allauthProjectBroker: value.slug,
					allauthWorkspaceId: workspaceId,
					allauthAllowLocalhost: allowLocalhost,
				}),
			],
		);
		await recordIssuerMutation(client, "/admin/oauth2/create-client", {
			userId: principal.user.id,
			clientId: created.clientId,
			targetId: created.clientId,
		});
		return { clientId: created.clientId, clientSecret: created.secret };
	};
	return transaction
		? register(transaction)
		: createPlatformIssuerStore(projectRegistryPool(env)).transaction(register);
}

/** Reconcile only server-owned BFF/default and fully verified custom callback origins for this stored broker. */
export async function updateProjectBrokerRedirects(
	principal: ControlPrincipal,
	project: Pick<Project, "id">,
	approvedOrigins: string[],
	env: AuthEnvironment,
	database?: PoolClient,
): Promise<void> {
	if (!database)
		return createPlatformIssuerStore(projectRegistryPool(env)).transaction(
			(client) =>
				updateProjectBrokerRedirects(
					principal,
					project,
					approvedOrigins,
					env,
					client,
				),
		);
	const current = (
		await database.query<Project>(
			'SELECT * FROM public."allauthProject" WHERE id=$1',
			[project.id],
		)
	).rows[0];
	if (!current) throw httpError("NOT_FOUND");
	await requireWorkspaceActor(principal, current.workspaceId, env, {
		database,
	});
	const defaults = domainDefaults(current.slug, env);
	const origins = defaults ? [defaults.accounts, defaults.frontendApi] : [];
	const installed = (
		await database.query<{ installed: boolean }>(
			"SELECT to_regclass('public.\"allauthCustomHostname\"') IS NOT NULL AS installed",
		)
	).rows[0]?.installed;
	if (installed && domainInfrastructure(env).configured) {
		const active = (
			await database.query<{ hostname: string }>(
				'SELECT h.hostname FROM public."allauthCustomHostname" h JOIN public."allauthDomainPair" d ON d.id=h."pairId" WHERE h."projectId"=$1 AND d.deleting=false AND (SELECT COUNT(*) FROM public."allauthCustomHostname" s WHERE s."pairId"=d.id AND s."ownershipVerifiedAt" IS NOT NULL AND s."providerStatus"=\'active\' AND s."sslStatus"=\'active\' AND s."routingVerifiedAt" IS NOT NULL AND s."lastIssue" IS NULL)=2 ORDER BY h.hostname LIMIT 6',
				[current.id],
			)
		).rows;
		origins.push(...active.map((host) => `https://${host.hostname}`));
	}
	if (
		approvedOrigins.length > 8 ||
		approvedOrigins.some((origin) => !origins.includes(origin))
	)
		throw httpError("FORBIDDEN", {
			message:
				"Callback origins must be active hostnames owned by this environment.",
		});
	const bffOrigins = [
		...new Set([current.primaryOrigin, ...current.origins]),
	].map((origin) => projectOrigin.parse(origin));
	if (bffOrigins.length > 11 || bffOrigins.includes(authOrigin(env)))
		throw httpError("BAD_REQUEST", {
			message: "Stored application origins are invalid.",
		});
	const redirects = [
		...bffOrigins.map((origin) => `${origin}/api/allauth/callback/allauth`),
		...origins.map((origin) => `${origin}/api/auth/callback/allauth`),
	];
	const allowLocalhost =
		current.environment === "development" &&
		bffOrigins.some((origin) => origin.startsWith("http:"));
	validateRedirectUris(redirects, { allowLocalhost });
	const metadata = {
		allauthProjectBroker: current.slug,
		allauthWorkspaceId: current.workspaceId,
		allauthAllowLocalhost: allowLocalhost,
	};
	// Older adapters stored metadata as a JSON string. Merge in the same write
	// so a concurrent edit to unrelated registration fields is preserved.
	const updated = await database.query(
		`UPDATE public."oauthClient" SET "redirectUris"=$2::jsonb, metadata=
			(CASE WHEN jsonb_typeof(metadata)='string' THEN (metadata #>> '{}')::jsonb
				 ELSE COALESCE(NULLIF(metadata,'null'::jsonb),'{}'::jsonb) END) || $3::jsonb,
			"updatedAt"=clock_timestamp()
		 WHERE "clientId"=$1 AND (metadata IS NULL OR jsonb_typeof(metadata) IN ('object','null')
			OR (jsonb_typeof(metadata)='string' AND jsonb_typeof((metadata #>> '{}')::jsonb)='object'))`,
		[
			current.brokerClientId,
			JSON.stringify(redirects),
			JSON.stringify(metadata),
		],
	);
	if (!updated.rowCount)
		throw httpError("NOT_FOUND", {
			message: "The stored application broker is unavailable.",
		});
	await recordIssuerMutation(database, "/admin/oauth2/update-client", {
		userId: principal.user.id,
		clientId: current.brokerClientId,
		targetId: current.brokerClientId,
	});
}
