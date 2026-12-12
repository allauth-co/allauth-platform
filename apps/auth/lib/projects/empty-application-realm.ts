import type { PoolClient, QueryResult } from "pg";
import { isConsoleReadCounter } from "./owned-project-native-admission";
import type { Project } from "./registry";
import { projectRealmMigrations } from "./registry";
import { checkedProjectSchema } from "./validation";

// Only remove the objects installed by AllAuth. An unfamiliar migration or a
// self-hosted extension must leave the entire application in place.
const tables = [
	"allauthMigrations",
	"allauthAnalyticsCoverage",
	"allauthAvatarLifecycle",
	"user",
	"session",
	"account",
	"verification",
	"organization",
	"organizationRole",
	"team",
	"teamMember",
	"member",
	"invitation",
	"twoFactor",
	"passkey",
	"ssoProvider",
	"scimManagedConnection",
	"scimManagedCredential",
	"scimManagedConnectionEvent",
	"scimConnectionBinding",
	"scimIdentityTombstone",
	"scimSubject",
	"scimUser",
	"scimProjectionGrant",
	"scimGroup",
	"scimGroupMember",
	"apikey",
	"jwks",
	"oauthClient",
	"oauthResource",
	"oauthClientResource",
	"oauthRefreshToken",
	"oauthAccessToken",
	"oauthConsent",
	"oauthClientAssertion",
	"allauthAudit",
	"allauthDirectory",
	"allauthDirectoryMembership",
	"rateLimit",
	"allauthEvent",
	"allauthSecurityPolicy",
	"allauthSecurityCounter",
	"allauthSecurityRule",
	"allauthKnownDevice",
	"allauthWebhookEndpoint",
	"allauthWebhookDelivery",
	"deviceCode",
	"walletAddress",
	"agentHost",
	"agent",
	"agentCapabilityGrant",
	"allauthAgentTask",
	"approvalRequest",
	"allauthAnalyticsEntity",
	"allauthAnalyticsActivity",
	"allauthAnalyticsDaily",
	"allauthAuthConfiguration",
	"allauthAvatarUserState",
	"allauthAvatarAsset",
	"allauthInvitationImport",
	"allauthManagedOrganization",
	"allauthManagedOrganizationExclusion",
	"allauthMachinePolicy",
	"allauthMachine",
	"allauthMachineGrant",
	"allauthMachineToken",
	"allauthOrganizationAccessKey",
	"allauthOrganizationDomain",
	"allauthEnrollmentProof",
	"allauthOrganizationExclusion",
	"allauthOrganizationRequest",
	"allauthOrganizationRoleSet",
	"allauthOrganizationRoleGrant",
	"allauthOrganizationProfile",
	"allauthPhone",
	"allauthPhoneChallenge",
	"allauthPhoneProof",
	"allauthDelivery",
	"allauthTravel",
	"allauthRegistration",
	"allauthRegistrationAcceptance",
	"allauthJwtTemplateSettings",
	"allauthSessionTask",
	"allauthProfileEmail",
	"allauthProfileEmailChallenge",
];
const triggers = [
	"enqueueAllauthWebhookEvent",
	"allauthAnalyticsIdentity",
	"allauthAnalyticsFirstActivity",
	"allauthAnalyticsSignIn",
	"allauth_avatar_guard",
	"allauth_guard_managed_organization_write",
	"allauth_guard_managed_organization_enterprise",
	"allauth_clear_organization_domain",
	"allauth_clear_organization_requests",
	"allauth_track_organization_membership",
	"allauth_retire_agent_tasks",
	"allauth_invalidate_session_task",
	"allauth_password_replaced",
	"allauth_guard_profile_email",
];

function realm(project: Project) {
	const schema = checkedProjectSchema(project.schemaName);
	if (schema !== `allauth_project_${project.id.replaceAll("-", "")}`)
		throw new Error(
			"The project storage namespace does not match its identifier.",
		);
	const qualify = (name: string) => `"${schema}"."${name}"`;
	return { schema, qualify, relations: tables.map(qualify).join(", ") };
}

/** Check the migration manifest and every table, including retained history and pending work. */
export async function emptyApplicationRealm(
	client: PoolClient,
	project: Project,
	lock: boolean,
) {
	const { schema, qualify, relations } = realm(project);
	const catalog = await client.query<{ name: string; plain: boolean }>(
		`SELECT c.relname AS name, c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relispartition AS plain
		 FROM pg_catalog.pg_class c
		 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=$1 AND c.relkind NOT IN ('i','I')`,
		[schema],
	);
	if (
		catalog.rows.length !== tables.length ||
		catalog.rows.some(({ name, plain }) => !plain || !tables.includes(name))
	)
		return false;
	// Include tables without a writer trigger. Once locked, DDL and data checks
	// use the same transaction and no writer can race the final emptiness test.
	if (lock)
		await client.query(
			`LOCK TABLE ${relations} IN ACCESS EXCLUSIVE MODE NOWAIT`,
		);
	const expected = await projectRealmMigrations();
	const applied = await client.query<{ name: string; checksum: string }>(
		`SELECT name,checksum FROM ${qualify("allauthMigrations")}`,
	);
	if (
		!expected.length ||
		applied.rows.length !== expected.length ||
		expected.some(
			({ name, checksum }) =>
				!applied.rows.some(
					(row) => row.name === name && row.checksum === checksum,
				),
		)
	)
		return false;
	// Read in bounded batches. No sign-in, write or unfamiliar counter is disposable.
	let cursor: string | null = null;
	for (;;) {
		const counters: QueryResult<{ key: string }> = await client.query(
			`SELECT "key" FROM ${qualify("rateLimit")} WHERE $1::text IS NULL OR "key">$1 ORDER BY "key" LIMIT 250`,
			[cursor],
		);
		if (!counters.rows.every(({ key }) => isConsoleReadCounter(key)))
			return false;
		if (counters.rows.length < 250) break;
		cursor = counters.rows.at(-1)!.key;
	}
	const checks = tables
		.filter((name) => name !== "allauthMigrations" && name !== "rateLimit")
		.map((name) => {
			const source = qualify(name);
			switch (name) {
				case "allauthAnalyticsCoverage":
					return `EXISTS (SELECT 1 FROM ${source} WHERE id='native-v1')`;
				case "allauthAvatarLifecycle":
					return `EXISTS (SELECT 1 FROM ${source} WHERE id=true AND "protocolVersion"=1)`;
				default:
					return `NOT EXISTS (SELECT 1 FROM ${source})`;
			}
		});
	return (
		(
			await client.query<{ empty: boolean }>(
				`SELECT ${checks.join(" AND ")} AS empty`,
			)
		).rows[0]?.empty === true
	);
}

/** Remove only the checked objects. RESTRICT protects dependencies outside the realm. */
export async function dropEmptyApplicationRealm(
	client: PoolClient,
	project: Project,
) {
	const { schema, relations, qualify } = realm(project);
	await client.query(`DROP TABLE ${relations} RESTRICT`);
	await client.query(
		`DROP FUNCTION ${triggers.map((name) => `${qualify(name)}()`).join(", ")} RESTRICT`,
	);
	await client.query(
		`DROP FUNCTION ${qualify("allauth_operator_event_type")}(text) RESTRICT`,
	);
	await client.query(`DROP SCHEMA "${schema}" RESTRICT`);
}
