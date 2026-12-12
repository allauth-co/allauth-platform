import type { PoolClient } from "pg";
import { httpError } from "../http-error";
import {
	hasOrganizationPermission,
	organizationRolePermissions,
} from "../projects/owned-project-organization-access";
import { projectOrganizations } from "../projects/owned-project-organization-store";
import { projectSsoDomainNames } from "../projects/owned-project-sso-domain";
import { domainChallenges } from "./domain";
import type {
	Administration,
	DomainChoice,
	OrganizationSettings,
	RoleSet,
} from "./policy";

/** Directory membership and application-managed ownership override self-service enrollment. */
export async function independentOrganization(
	db: PoolClient,
	organizationId: string,
) {
	const blocked = await db.query(
		`SELECT 1 FROM "allauthManagedOrganization" WHERE "organizationId"=$1
    UNION ALL SELECT 1 FROM "allauthDirectory" WHERE "organizationId"=$1
    UNION ALL SELECT 1 FROM "scimManagedConnection" WHERE "provisioningDomainId"='organization:' || $1 AND status <> 'decommissioned'
    UNION ALL SELECT 1 FROM "scimConnectionBinding" WHERE "provisioningDomainId"='organization:' || $1 AND "decommissionStatus" <> 'decommissioned'`,
		[organizationId],
	);
	return blocked.rowCount === 0;
}

async function verifiedDomains(db: PoolClient, organizationId: string) {
	const rows = await db.query<{ id: string; domain: string }>(
		`SELECT id,domain FROM "ssoProvider"
    WHERE "organizationId"=$1 AND "domainVerified" IS TRUE ORDER BY id FOR SHARE`,
		[organizationId],
	);
	const domains = new Map<
		string,
		{ provider: string | null; proof: string | null }
	>();
	for (const record of await domainChallenges(db, organizationId)) {
		if (record.verified)
			domains.set(record.domain, { provider: null, proof: record.id });
	}
	for (const row of rows.rows) {
		for (const domain of projectSsoDomainNames(row.domain) ?? [])
			domains.set(domain, { provider: row.id, proof: null });
	}
	return domains;
}

async function settings(
	db: PoolClient,
	organizationId: string,
	memberIds: string[] = [],
): Promise<OrganizationSettings> {
	const profile = (
		await db.query<OrganizationSettings["profile"]>(
			`SELECT "publicMetadata","privateMetadata","roleSet" FROM "allauthOrganizationProfile" WHERE "organizationId"=$1`,
			[organizationId],
		)
	).rows[0];
	const domains = new Map<string, DomainChoice["mode"]>();
	if (await independentOrganization(db, organizationId)) {
		for (const domain of (await verifiedDomains(db, organizationId)).keys())
			domains.set(domain, "off");
	}
	for (const { domain, mode } of (
		await db.query<DomainChoice>(
			`SELECT domain,mode FROM "allauthOrganizationDomain" WHERE "organizationId"=$1 ORDER BY domain`,
			[organizationId],
		)
	).rows)
		domains.set(domain, mode);
	return {
		proofs: await domainChallenges(db, organizationId),
		grants: (
			await db.query<OrganizationSettings["grants"][number]>(
				`SELECT g."memberId",g.role FROM "allauthOrganizationRoleGrant" g JOIN "member" m ON m.id=g."memberId" WHERE m."organizationId"=$1 AND m.id=ANY($2::text[])`,
				[organizationId, memberIds],
			)
		).rows,
		domains: Array.from(domains, ([domain, mode]) => ({ domain, mode })),
		profile: profile ?? {
			roleSet: null,
			publicMetadata: {},
			privateMetadata: {},
		},
		roleSets: (
			await db.query<RoleSet>(
				'SELECT name,roles FROM "allauthOrganizationRoleSet" ORDER BY name',
			)
		).rows,
	};
}

function conflict(message: string): never {
	throw httpError("CONFLICT", { message });
}

/** The caller locks the workspace administrator and selects the immutable project schema first. */
export async function administer(
	db: PoolClient,
	input: Administration,
	verifiedChallenge?: string,
) {
	if (input.action === "define") {
		await db.query(
			`INSERT INTO "allauthOrganizationRoleSet"(name,roles) VALUES ($1,$2::jsonb)
      ON CONFLICT(name) DO UPDATE SET roles=EXCLUDED.roles`,
			[input.name, JSON.stringify(input.roles)],
		);
		// Removing a role must not leave a grant that silently becomes active if the name returns.
		await db.query(
			`DELETE FROM "allauthOrganizationRoleGrant" WHERE "roleSet"=$1 AND NOT (role=ANY($2::text[]))`,
			[input.name, Object.keys(input.roles)],
		);
		return { success: true };
	}
	const { organizationId } = input;
	const realm = projectOrganizations(db);
	if (
		!(await realm.organization(
			organizationId,
			"id",
			input.action === "read" ? true : "exclusive",
		)) ||
		(await realm.managedPolicy(organizationId))
	)
		throw httpError("NOT_FOUND");
	switch (input.action) {
		case "read":
			return settings(db, organizationId, input.memberIds);
		case "checkDomain":
			if (
				!verifiedChallenge ||
				!(await independentOrganization(db, organizationId)) ||
				!(
					await db.query(
						`UPDATE "allauthEnrollmentProof" SET verified=TRUE,"expiresAt"=clock_timestamp()+interval '30 days'
				 WHERE "organizationId"=$1 AND id=$2 AND challenge=$3 AND NOT verified AND "expiresAt">clock_timestamp()`,
						[organizationId, input.id, verifiedChallenge],
					)
				).rowCount
			)
				conflict("Refresh the domain request and check its verification.");
			break;
		case "removeDomain":
			if (
				!(
					await db.query(
						'DELETE FROM "allauthEnrollmentProof" WHERE "organizationId"=$1 AND id=$2',
						[organizationId, input.id],
					)
				).rowCount
			)
				conflict("Refresh the domain request.");
			break;
		case "domain": {
			const provider =
				input.mode === "off"
					? null
					: (await verifiedDomains(db, organizationId)).get(input.domain);
			if (
				input.mode !== "off" &&
				(!provider || !(await independentOrganization(db, organizationId)))
			)
				conflict(
					"Choose an active, verified domain without directory provisioning.",
				);
			const current = (
				await db.query<{ mode: string }>(
					`SELECT mode FROM "allauthOrganizationDomain" WHERE "organizationId"=$1 AND domain=$2 FOR UPDATE`,
					[organizationId, input.domain],
				)
			).rows[0];
			if (current?.mode === input.mode) break;
			// Replacing a policy cancels requests made under its prior mode.
			await db.query(
				`DELETE FROM "allauthOrganizationDomain" WHERE "organizationId"=$1 AND domain=$2`,
				[organizationId, input.domain],
			);
			if (input.mode !== "off" && provider) {
				await db.query(
					'DELETE FROM "allauthEnrollmentProof" WHERE domain=$1 AND "expiresAt"<=clock_timestamp() AND verified',
					[input.domain],
				);
				await db.query(
					`INSERT INTO "allauthOrganizationDomain" ("organizationId",domain,mode,"providerRow",proof) VALUES ($1,$2,$3,$4,$5)`,
					[
						organizationId,
						input.domain,
						input.mode,
						provider.provider,
						provider.proof,
					],
				);
			}
			break;
		}
		case "metadata": {
			await db.query(
				`INSERT INTO "allauthOrganizationProfile" ("organizationId","publicMetadata","privateMetadata") VALUES ($1,$2::jsonb,$3::jsonb)
        ON CONFLICT ("organizationId") DO UPDATE SET "publicMetadata"=EXCLUDED."publicMetadata","privateMetadata"=EXCLUDED."privateMetadata"`,
				[
					organizationId,
					JSON.stringify(input.publicMetadata),
					JSON.stringify(input.privateMetadata),
				],
			);
			break;
		}
		case "assign": {
			if (
				input.roleSet &&
				!(
					await db.query(
						'SELECT 1 FROM "allauthOrganizationRoleSet" WHERE name=$1 FOR SHARE',
						[input.roleSet],
					)
				).rowCount
			)
				conflict("Choose an existing role set.");
			await db.query(
				`INSERT INTO "allauthOrganizationProfile" ("organizationId","roleSet") VALUES ($1,$2)
        ON CONFLICT ("organizationId") DO UPDATE SET "roleSet"=EXCLUDED."roleSet"`,
				[organizationId, input.roleSet],
			);
			await db.query(
				`DELETE FROM "allauthOrganizationRoleGrant" g USING "member" m
        WHERE g."memberId"=m.id AND m."organizationId"=$1 AND g."roleSet" IS DISTINCT FROM $2`,
				[organizationId, input.roleSet],
			);
			break;
		}
		case "grant": {
			if (
				!(
					await db.query(
						'SELECT 1 FROM "member" WHERE id=$1 AND "organizationId"=$2 FOR SHARE',
						[input.memberId, organizationId],
					)
				).rowCount
			)
				throw httpError("NOT_FOUND");

			const selected = await db.query<{ name: string }>(
				`SELECT s.name FROM "allauthOrganizationRoleSet" s JOIN "allauthOrganizationProfile" p ON p."roleSet"=s.name
        WHERE p."organizationId"=$1 AND s.name=$3 AND ($2::text IS NULL OR s.roles ? $2) FOR SHARE OF s,p`,
				[organizationId, input.role, input.roleSet],
			);
			if (!selected.rows[0]) conflict("Choose a role from the assigned set.");
			if (!input.role) {
				await db.query(
					'DELETE FROM "allauthOrganizationRoleGrant" WHERE "memberId"=$1',
					[input.memberId],
				);
				break;
			}
			await db.query(
				`INSERT INTO "allauthOrganizationRoleGrant" ("memberId","roleSet",role) VALUES ($1,$2,$3)
        ON CONFLICT ("memberId") DO UPDATE SET "roleSet"=EXCLUDED."roleSet",role=EXCLUDED.role`,
				[input.memberId, selected.rows[0].name, input.role],
			);
		}
	}
	return { success: true };
}

/** Evaluate project application permissions in one assigned role, isolated from all built-in privileges. */
export async function hasApplicationPermission(
	db: PoolClient,
	organizationId: string,
	memberId: string,
	permissions: Record<string, string[]>,
) {
	if (
		!Object.keys(permissions).every((resource) => resource.startsWith("app."))
	)
		return false;
	const grant = (
		await db.query<{ permission: string }>(
			`SELECT (s.roles->g.role)::text AS permission FROM "allauthOrganizationRoleGrant" g
    JOIN "member" m ON m.id=g."memberId" JOIN "allauthOrganizationProfile" p ON p."organizationId"=m."organizationId" AND p."roleSet"=g."roleSet"
    JOIN "allauthOrganizationRoleSet" s ON s.name=g."roleSet" WHERE m.id=$1 AND m."organizationId"=$2 AND s.roles ? g.role`,
			[memberId, organizationId],
		)
	).rows[0];
	if (!grant) return false;
	const access = organizationRolePermissions([
		{ role: "assigned", permission: grant.permission },
	]);
	return !!access && hasOrganizationPermission(access, "assigned", permissions);
}
