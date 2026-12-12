import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { recordOwnedProjectEvent } from "../projects/owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "../projects/owned-project-native-admission";
import type {
	OrganizationSession,
	OwnedProjectOrganizationOptions,
} from "../projects/owned-project-organization";
import {
	hasOrganizationPermission,
	organizationRolePermissions,
} from "../projects/owned-project-organization-access";
import {
	organizationFailure as failure,
	organizationValidationFailure as invalidBody,
	organizationJson as json,
} from "../projects/owned-project-organization-response";
import { projectOrganizations } from "../projects/owned-project-organization-store";
import { projectSsoDomainNames } from "../projects/owned-project-sso-domain";
import { requestDomain } from "./domain";
import type { InvitationOffer } from "./policy";
import { emailDomain, enrollment } from "./policy";
import { independentOrganization } from "./store";

const denied = () =>
	failure(
		403,
		"ENROLLMENT_UNAVAILABLE",
		"Organization enrollment is unavailable.",
	);
const missing = () =>
	failure(
		404,
		"REQUEST_NOT_FOUND",
		"This membership request is no longer available.",
	);
const eligibleUser = `u."emailVerified" IS TRUE AND u.banned IS DISTINCT FROM TRUE AND u."directoryDisabled" IS DISTINCT FROM TRUE
  AND u."isAnonymous" IS DISTINCT FROM TRUE AND u."directoryManaged" IS DISTINCT FROM TRUE`;

async function offer(
	db: PoolClient,
	email: string,
	userId: string,
	organizationId?: string,
): Promise<InvitationOffer | null> {
	const domain = emailDomain(email);
	if (!domain) return null;
	const result = await db.query<
		InvitationOffer & {
			verifiedDomains: string;
			providerRow: string | null;
			proof: string | null;
		}
	>(
		`SELECT o.id AS "organizationId",o.name,d.mode,d."providerRow",d.proof,d.domain AS "verifiedDomains",
    EXISTS (SELECT 1 FROM "allauthOrganizationRequest" r WHERE r."organizationId"=o.id AND r."userId"=$2 AND r.email=$3
      AND r."createdAt">clock_timestamp()-interval '30 days') AS pending
    FROM "allauthOrganizationDomain" d
    JOIN "organization" o ON o.id=d."organizationId"
    WHERE d.domain=$1 AND ($4::text IS NULL OR o.id=$4)
    AND NOT EXISTS(SELECT 1 FROM "member" m WHERE m."organizationId"=o.id AND m."userId"=$2)
    AND NOT EXISTS(SELECT 1 FROM "allauthOrganizationExclusion" e WHERE e."organizationId"=o.id AND e."userId"=$2)
    AND NOT EXISTS(SELECT 1 FROM "invitation" i WHERE i."organizationId"=o.id AND i.email=lower($3) AND i.status='pending' AND i."expiresAt">clock_timestamp())
    FOR SHARE OF d`,
		[domain, userId, email, organizationId ?? null],
	);
	const match = result.rows[0];
	if (
		!match ||
		!projectSsoDomainNames(match.verifiedDomains)?.includes(domain) ||
		!(await independentOrganization(db, match.organizationId))
	)
		return null;
	const { verifiedDomains: _domains, providerRow, proof, ...choice } = match;
	if (providerRow) {
		const provider = (
			await db.query<{ domain: string }>(
				'SELECT domain FROM "ssoProvider" WHERE id=$1 AND "organizationId"=$2 AND "domainVerified" IS TRUE FOR SHARE',
				[providerRow, match.organizationId],
			)
		).rows[0];
		if (!provider || !projectSsoDomainNames(provider.domain)?.includes(domain))
			return null;
	} else if (
		!proof ||
		!(
			await db.query(
				'SELECT 1 FROM "allauthEnrollmentProof" WHERE id=$1 AND verified AND domain=$2 AND "organizationId"=$3 AND "expiresAt">clock_timestamp() FOR SHARE',
				[proof, domain, match.organizationId],
			)
		).rowCount
	)
		return null;
	return choice;
}

async function queue(db: PoolClient, organizationId: string, offset: number) {
	await db.query(
		`DELETE FROM "allauthOrganizationRequest" WHERE "organizationId"=$1 AND "createdAt"<=clock_timestamp()-interval '30 days'`,
		[organizationId],
	);
	const requests = await db.query<{
		id: string;
		email: string;
		createdAt: Date;
	}>(
		`SELECT r.id,r.email,r."createdAt" FROM "allauthOrganizationRequest" r
    JOIN "user" u ON u.id=r."userId" AND u.email=r.email
    JOIN "allauthOrganizationDomain" d ON d."organizationId"=r."organizationId" AND d.domain=r.domain AND d.mode='suggestion'
    LEFT JOIN "ssoProvider" p ON p.id=d."providerRow" AND p."organizationId"=d."organizationId" AND p."domainVerified" IS TRUE
    LEFT JOIN "allauthEnrollmentProof" f ON f.id=d.proof AND f.verified AND f."expiresAt">clock_timestamp()
    WHERE (p.id IS NOT NULL OR f.id IS NOT NULL) AND r."organizationId"=$1 AND r."createdAt">clock_timestamp()-interval '30 days' AND ${eligibleUser}
    ORDER BY r."createdAt",r.id LIMIT 26 OFFSET $2`,
		[organizationId, offset],
	);
	return json({
		requests: requests.rows.slice(0, 25),
		more: requests.rows.length > 25,
	});
}

/** Resolve consent, current recipient and reviewer authority in the existing locked project session. */
export async function handleEnrollment(
	db: PoolClient,
	principal: OrganizationSession,
	raw: unknown,
	request: Request,
	options: OwnedProjectOrganizationOptions,
) {
	const parsed = enrollment.safeParse(raw);
	if (!parsed.success) return invalidBody();
	const input = parsed.data;
	const { user, session } = principal;
	if (
		options.project.schemaName === "public" ||
		user.isAnonymous ||
		user.banned ||
		user.directoryDisabled ||
		!user.emailVerified ||
		session.impersonatedBy ||
		[
			"authorization",
			"x-api-key",
			"allauth-backend-key",
			"allauth-machine-key",
		].some((header) => request.headers.has(header))
	)
		return denied();
	const limited = await admitOwnedProjectNativeRoute(
		db,
		options.auditContext?.(request).ipAddress ?? null,
		"/organization/enrollment/" + user.id,
		{ max: 60, windowMs: 60_000 },
	);
	if (limited) return limited;
	const realm = projectOrganizations(db);
	const blocked = async (email: string) =>
		options.denyEnrollment?.(db, request, email);
	if (await blocked(user.email)) return denied();
	if (input.action === "discover") {
		const choice = user.directoryManaged
			? null
			: await offer(db, user.email, user.id);
		return json({ offers: choice ? [choice] : [] });
	}
	const { organizationId } = input;
	const event = (type: string, userId: string, targetId: string) =>
		recordOwnedProjectEvent(db, {
			type,
			outcome: "success",
			actorId: user.id,
			userId,
			organizationId,
			targetId,
		});
	if (input.action === "withdraw") {
		const deleted = await db.query<{ id: string }>(
			'DELETE FROM "allauthOrganizationRequest" WHERE "organizationId"=$1 AND "userId"=$2 RETURNING id',
			[organizationId, user.id],
		);
		if (deleted.rows[0])
			await event(
				"organization.request.withdrawn",
				user.id,
				deleted.rows[0].id,
			);
		return json({ success: true });
	}
	if (
		!(await realm.organization(organizationId, "id", "exclusive")) ||
		(await realm.managedPolicy(organizationId))
	)
		return denied();
	if (input.action === "requestDomain") {
		const member = await realm.member(user.id, organizationId, true);
		const domain = emailDomain(user.email);
		if (
			!domain ||
			user.directoryManaged ||
			!member?.role.split(",").includes("owner") ||
			!(await independentOrganization(db, organizationId))
		)
			return denied();
		const proof = await requestDomain(db, organizationId, domain);
		if (!proof) return denied();
		await event("organization.domain.requested", user.id, proof.id);
		return json(proof);
	}
	if (input.action === "profile") {
		const member = await realm.member(user.id, organizationId, true);
		if (!member) return denied();
		const profile = await db.query(
			`SELECT p."publicMetadata", p."roleSet",g.role AS "applicationRole" FROM "allauthOrganizationProfile" p
      LEFT JOIN "allauthOrganizationRoleGrant" g ON g."memberId"=$2 AND p."roleSet"=g."roleSet" WHERE p."organizationId"=$1`,
			[organizationId, member.id],
		);
		return json(
			profile.rows[0] ?? {
				publicMetadata: {},
				roleSet: null,
				applicationRole: null,
			},
		);
	}
	let candidate = { id: user.id, email: user.email };
	if (input.action === "review" || input.action === "queue") {
		const member = await realm.member(user.id, organizationId, true);
		const access = organizationRolePermissions(
			await realm.roles(organizationId, true),
		);
		if (
			!member ||
			!access ||
			!hasOrganizationPermission(access, member.role, {
				member: ["create"],
				invitation: ["create"],
			})
		)
			return denied();
		if (!(await independentOrganization(db, organizationId)))
			return input.action === "queue"
				? json({ requests: [], more: false })
				: denied();
		if (input.action === "queue")
			return queue(db, organizationId, input.offset);
		const pending = await db.query<{ id: string; email: string }>(
			`SELECT u.id,u.email FROM "allauthOrganizationRequest" r
      JOIN "user" u ON r."userId"=u.id AND r.email=u.email
      WHERE r."organizationId"=$1 AND r.id=$2 AND r."createdAt">clock_timestamp()-interval '30 days'
      AND ${eligibleUser} FOR UPDATE OF u,r`,
			[organizationId, input.requestId],
		);
		if (!pending.rows[0] || pending.rows[0].id === user.id) return missing();
		candidate = pending.rows[0];
		if (input.decision === "reject") {
			await db.query('DELETE FROM "allauthOrganizationRequest" WHERE id=$1', [
				input.requestId,
			]);
			await db.query(
				'INSERT INTO "allauthOrganizationExclusion" ("organizationId","userId") VALUES ($1,$2) ON CONFLICT DO NOTHING',
				[organizationId, candidate.id],
			);
			await event(
				"organization.request.rejected",
				candidate.id,
				input.requestId,
			);
			return json({ success: true });
		}
		if (await blocked(candidate.email)) return denied();
	} else if (user.directoryManaged) return denied();
	const choice = await offer(db, candidate.email, candidate.id, organizationId);
	if (
		!choice ||
		choice.mode !==
			(input.action === "accept" || input.action === "decline"
				? "invitation"
				: "suggestion")
	)
		return denied();
	if (input.action === "decline") {
		await db.query(
			'INSERT INTO "allauthOrganizationExclusion" ("organizationId","userId") VALUES ($1,$2) ON CONFLICT DO NOTHING',
			[organizationId, user.id],
		);
		await event("organization.offer.declined", user.id, organizationId);
		return json({ success: true });
	}
	if (input.action === "request") {
		if (!choice.pending) {
			const id = randomUUID();
			await db.query(
				`INSERT INTO "allauthOrganizationRequest" (id,"organizationId","userId",email,domain) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT ("organizationId","userId") DO UPDATE SET id=EXCLUDED.id,email=EXCLUDED.email,domain=EXCLUDED.domain,"createdAt"=clock_timestamp()`,
				[id, organizationId, user.id, user.email, emailDomain(user.email)],
			);
			await event("organization.request.created", user.id, id);
		}
		return json({ pending: true });
	}
	await realm.lockMemberBudget(organizationId);
	const limit = options.membershipLimit
		? await options.membershipLimit(db)
		: 100;
	if (limit !== null && (await realm.memberCount(organizationId)) >= limit)
		return failure(
			403,
			"ORGANIZATION_MEMBERSHIP_LIMIT_REACHED",
			"Organization membership limit reached",
		);
	if (await realm.member(candidate.id, organizationId, true)) return denied();
	const member = await realm.insertMember(
		organizationId,
		candidate.id,
		"member",
	);
	if (input.action === "review")
		await event("organization.request.approved", candidate.id, input.requestId);
	await event("organization.member.added", candidate.id, member.id);
	return json({ member });
}
