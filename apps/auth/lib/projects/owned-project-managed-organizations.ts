import type { Pool, PoolClient } from "pg";
import * as z from "zod";
import { createProjectEngineStore } from "./owned-project-engine-store";
import {
	cancelInvitation,
	issueInvitation,
} from "./owned-project-organization";
import type { OwnedProjectInvitationEmail } from "./owned-project-organization-email";
import { retryProjectOrganizationTransaction } from "./owned-project-organization-lifecycle-store";
import {
	organizationFailure as failure,
	organizationValidationFailure as invalidBody,
	organizationJson as json,
} from "./owned-project-organization-response";
import type {
	InvitationRecord,
	OrganizationRecord,
} from "./owned-project-organization-store";
import { projectOrganizations } from "./owned-project-organization-store";
import type { Project } from "./registry";

const id = z
	.string()
	.min(1)
	.max(160)
	.regex(/^[A-Za-z0-9_-]+$/);
const name = z.string().trim().min(1).max(255);
const logo = z
	.url({ protocol: /^https$/ })
	.max(2048)
	.nullable()
	.optional();
const joinPolicy = z.enum(["restricted", "open"]);
const role = z.enum(["member", "admin"]);
const target = { organizationId: id };
const acting = { ...target, actorId: id, operator: z.boolean().optional() };
const member = { ...acting, memberId: id };
const inputs = z.discriminatedUnion("action", [
	z.strictObject({
		action: z.literal("create"),
		externalId: z
			.string()
			.min(1)
			.max(160)
			.regex(/^[A-Za-z0-9_:.-]+$/),
		name,
		slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,63}$/),
		ownerId: id,
		joinPolicy,
		logo,
	}),
	z.strictObject({ action: z.literal("get"), ...target }),
	z.strictObject({
		action: z.literal("update"),
		...target,
		name: name.optional(),
		logo,
		joinPolicy: joinPolicy.optional(),
	}),
	z.strictObject({
		action: z.literal("list-invitations"),
		...acting,
		limit: z.number().int().min(1).max(100).default(25),
		offset: z.number().int().min(0).max(100_000).default(0),
	}),
	z.strictObject({
		action: z.literal("invite"),
		...acting,
		email: z.email().max(320),
		role,
		resend: z.boolean().optional(),
	}),
	z.strictObject({
		action: z.literal("revoke-invite"),
		...acting,
		invitationId: id,
	}),
	z.strictObject({ action: z.literal("remove-member"), ...member }),
	z.strictObject({ action: z.literal("set-member-role"), ...member, role }),
	z.strictObject({ action: z.literal("transfer-owner"), ...member }),
]);

type Input = z.infer<typeof inputs>;
type ManagedOrganization = Pick<
	OrganizationRecord,
	"id" | "name" | "slug" | "logo"
> & {
	externalId: string;
	initialOwnerId: string;
	joinPolicy: z.infer<typeof joinPolicy>;
};
type VerifiedUser = { id: string; name: string; email: string };

const notAllowed = () =>
	failure(403, "FORBIDDEN", "The organization action is not permitted.");
const notFound = () =>
	failure(404, "NOT_FOUND", "Managed organization record not found.");
const conflict = () =>
	failure(
		409,
		"CONFLICT",
		"The organization action conflicts with current state.",
	);
const memberLimit = () =>
	failure(
		403,
		"ORGANIZATION_MEMBER_LIMIT_REACHED",
		"This organization has reached its member limit.",
	);

const projectOrganization = ({
	initialOwnerId: _owner,
	...organization
}: ManagedOrganization) => ({ organization });
const projectInvitation = ({
	id,
	organizationId,
	email,
	role,
	status,
	expiresAt,
}: InvitationRecord) => ({
	id,
	organizationId,
	email,
	role,
	status,
	expiresAt,
});

const selectManaged = `SELECT o.id, o.name, o.slug, o.logo, m."externalId", m."initialOwnerId", m."joinPolicy"
	FROM "allauthManagedOrganization" m JOIN "organization" o ON o.id = m."organizationId"`;

async function verifiedUser(client: PoolClient, id: string) {
	const result = await client.query<VerifiedUser>(
		`SELECT id, name, email FROM "user" WHERE id = $1 AND "emailVerified" = true
		AND banned IS DISTINCT FROM true AND "directoryDisabled" IS DISTINCT FROM true
		AND "isAnonymous" IS DISTINCT FROM true FOR SHARE`,
		[id],
	);
	return result.rows[0];
}

const roleIncludes = (role: string, name: string) =>
	role.split(",").includes(name);

/** Write a project-managed organization through the fenced native realm writer. */
export function createManagedOrganizationService(options: {
	database: Pool;
	project: Pick<Project, "schemaName">;
	membershipLimit?: (client: PoolClient) => Promise<number | null>;
	invitationEmail?: OwnedProjectInvitationEmail;
}) {
	const store = createProjectEngineStore(
		options.database,
		options.project.schemaName,
	);

	function emit(
		client: PoolClient,
		credentialId: string,
		type: string,
		organizationId: string,
		actorId?: string,
		targetId?: string,
		userId?: string,
	) {
		return store.recordEvent(client, {
			type,
			outcome: "success",
			organizationId,
			actorId,
			targetId,
			userId,
			clientId: credentialId,
		});
	}

	type InviteNotification = Parameters<OwnedProjectInvitationEmail["send"]>[0];
	type Result =
		| Response
		| { response: Response; notification: InviteNotification };
	async function dispatch(
		client: PoolClient,
		input: Input,
		credentialId: string,
	): Promise<Result> {
		const realm = projectOrganizations(client);
		if (input.action === "create") {
			await client.query(
				"SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':managed-org:' || $1, 0))",
				[input.externalId],
			);
			const existing = (
				await client.query<ManagedOrganization>(
					`${selectManaged} WHERE m."externalId" = $1`,
					[input.externalId],
				)
			).rows[0];
			if (existing)
				return existing.slug === input.slug &&
					existing.initialOwnerId === input.ownerId
					? json(projectOrganization(existing))
					: conflict();
			if (!(await verifiedUser(client, input.ownerId))) return notAllowed();
			if (
				options.membershipLimit &&
				(await options.membershipLimit(client)) === 0
			)
				return memberLimit();
			const created = await realm.create(input, input.ownerId);
			if (!created) return conflict();
			await client.query(
				`INSERT INTO "allauthManagedOrganization" ("organizationId", "externalId", "initialOwnerId", "joinPolicy")
				 VALUES ($1, $2, $3, $4)`,
				[
					created.organization.id,
					input.externalId,
					input.ownerId,
					input.joinPolicy,
				],
			);
			const { id, name, slug, logo } = created.organization;
			await emit(
				client,
				credentialId,
				"organization.created",
				id,
				undefined,
				id,
				input.ownerId,
			);
			return json(
				projectOrganization({
					id,
					name,
					slug,
					logo,
					externalId: input.externalId,
					initialOwnerId: input.ownerId,
					joinPolicy: input.joinPolicy,
				}),
				201,
			);
		}

		const { organizationId } = input;
		const selected = (
			await client.query<ManagedOrganization>(
				`${selectManaged} WHERE o.id = $1${input.action === "get" ? "" : " FOR NO KEY UPDATE OF o, m"}`,
				[organizationId],
			)
		).rows[0];
		if (!selected) return notFound();
		if (input.action === "get") return json(projectOrganization(selected));
		if (input.action === "update") {
			await realm.allowManagedWrite(organizationId);
			const updated = await realm.updateOrganization(organizationId, {
				name: input.name,
				logo: input.logo,
			});
			if (!updated) return notFound();
			if (input.joinPolicy && input.joinPolicy !== selected.joinPolicy)
				await client.query(
					`UPDATE "allauthManagedOrganization" SET "joinPolicy" = $2, "updatedAt" = statement_timestamp() WHERE "organizationId" = $1`,
					[organizationId, input.joinPolicy],
				);
			await emit(
				client,
				credentialId,
				"organization.updated",
				organizationId,
				undefined,
				organizationId,
			);
			return json(
				projectOrganization({
					...selected,
					name: updated.name,
					logo: updated.logo,
					joinPolicy: input.joinPolicy ?? selected.joinPolicy,
				}),
			);
		}

		const actor = await verifiedUser(client, input.actorId);
		if (!actor) return notAllowed();
		const actorMember = await realm.member(actor.id, organizationId, true);
		const owner = Boolean(
			actorMember && roleIncludes(actorMember.role, "owner"),
		);
		const admin = Boolean(
			actorMember && roleIncludes(actorMember.role, "admin"),
		);
		const operator = input.operator === true;
		if (!owner && !admin && !operator) return notAllowed();
		const mayManageAdmins = owner || operator;
		const currentOwners = async () =>
			(
				await client.query<{ id: string }>(
					`SELECT id FROM "member" WHERE "organizationId" = $1 AND 'owner' = ANY(string_to_array(role, ',')) ORDER BY id LIMIT 2`,
					[organizationId],
				)
			).rows;

		if (input.action === "list-invitations") {
			const invitations = await realm.listInvitations(
				organizationId,
				input.limit,
				input.offset,
			);
			const total =
				(
					await client.query<{ total: number }>(
						'SELECT count(*)::integer AS total FROM "invitation" WHERE "organizationId" = $1',
						[organizationId],
					)
				).rows[0]?.total ?? 0;
			return json({
				invitations: invitations.map(projectInvitation),
				total,
				limit: input.limit,
				offset: input.offset,
			});
		}

		if (input.action === "invite" || input.action === "revoke-invite") {
			// A service operator can act without membership. Native invitation
			// context still belongs to a live owner in the target organization.
			const firstOwner =
				!owner && !admin ? (await currentOwners())[0] : undefined;
			const nativeOwner =
				firstOwner &&
				(await realm.lifecycleMember(firstOwner.id, organizationId));
			const inviter = nativeOwner
				? await verifiedUser(client, nativeOwner.userId)
				: actor;
			if (!inviter || (!owner && !admin && !nativeOwner)) return notAllowed();

			if (input.action === "invite") {
				if (input.role === "admin" && !mayManageAdmins) return notAllowed();
				const email = input.email.toLowerCase();
				const existing = await realm.pendingInvitation(organizationId, email);
				if (existing && existing.role !== input.role) return conflict();
				if (existing && !input.resend)
					return json({ invitation: projectInvitation(existing) });
				const result = await issueInvitation(realm, input, { user: inviter });
				if (result instanceof Response) return result;
				const invitation = result.notification.invitation;
				await emit(
					client,
					credentialId,
					"organization.invitation.created",
					organizationId,
					actor.id,
					invitation.id,
				);
				return {
					response: json({ invitation: projectInvitation(invitation) }),
					notification: result.notification,
				};
			}

			const invitation = await realm.invitation(input.invitationId, true);
			if (!invitation || invitation.organizationId !== organizationId)
				return notFound();
			if (invitation.role !== "member" && !mayManageAdmins) return notAllowed();
			if (invitation.status === "canceled")
				return json({ invitation: projectInvitation(invitation) });
			if (invitation.status !== "pending") return conflict();
			const result = await cancelInvitation(realm, input, { user: inviter });
			if (!result.ok) return result;
			const canceled = await realm.invitation(invitation.id);
			if (!canceled) return notFound();
			await emit(
				client,
				credentialId,
				"organization.invitation.cancelled",
				organizationId,
				actor.id,
				canceled.id,
			);
			return json({ invitation: projectInvitation(canceled) });
		}

		const target = await realm.lifecycleMember(input.memberId, organizationId);
		if (!target || target.organizationId !== organizationId) return notFound();
		const { user: _user, ...member } = target;
		if (input.action === "transfer-owner") {
			if (!mayManageAdmins) return notAllowed();
			const owners = await currentOwners();
			if (owners.length !== 1) return conflict();
			const previous = await realm.lifecycleMember(
				owners[0]!.id,
				organizationId,
			);
			if (!previous || previous.organizationId !== organizationId)
				return conflict();
			if (previous.id === target.id) return json({ member });
			if (!(await verifiedUser(client, target.userId))) return notAllowed();
			await realm.allowManagedWrite(organizationId);
			const promoted = await realm.updateOrganizationMemberRole(
				target,
				"owner",
			);
			const formerOwner = await realm.updateOrganizationMemberRole(
				previous,
				"admin",
			);
			if (!promoted || !formerOwner)
				throw new Error("Organization ownership changed while locked.");
			await emit(
				client,
				credentialId,
				"organization.member.role-updated",
				organizationId,
				actor.id,
				promoted.id,
				promoted.userId,
			);
			await emit(
				client,
				credentialId,
				"organization.member.role-updated",
				organizationId,
				actor.id,
				formerOwner.id,
				formerOwner.userId,
			);
			return json({ member: promoted, formerOwner });
		}

		if (
			roleIncludes(target.role, "owner") ||
			(target.role !== "member" && !mayManageAdmins)
		)
			return notAllowed();
		if (input.action === "set-member-role") {
			if (!mayManageAdmins) return notAllowed();
			if (target.role === input.role) return json({ member });
			await realm.allowManagedWrite(organizationId);
			const updated = await realm.updateOrganizationMemberRole(
				target,
				input.role,
			);
			if (!updated) return notFound();
			await emit(
				client,
				credentialId,
				"organization.member.role-updated",
				organizationId,
				actor.id,
				updated.id,
				updated.userId,
			);
			return json({ member: updated });
		}

		if (!(await realm.removeOrganizationMember(target))) return notFound();
		await client.query(
			`INSERT INTO "allauthManagedOrganizationExclusion" ("organizationId", "userId") VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			[organizationId, target.userId],
		);
		await emit(
			client,
			credentialId,
			"organization.member.removed",
			organizationId,
			actor.id,
			target.id,
			target.userId,
		);
		return json({ member });
	}

	return async (raw: unknown, credentialId: string) => {
		const input = inputs.safeParse(raw);
		if (!input.success) return invalidBody();
		let result: Result;
		try {
			result = await retryProjectOrganizationTransaction(() =>
				store.transaction((client) =>
					dispatch(client, input.data, credentialId),
				),
			);
		} catch (error) {
			if (
				error &&
				typeof error === "object" &&
				"code" in error &&
				error.code === "PAA01"
			)
				return memberLimit();
			throw error;
		}
		if (result instanceof Response) return result;
		try {
			await options.invitationEmail?.send({
				...result.notification,
				useApplicationOrigin: true,
			});
		} catch {
			options.invitationEmail?.onFailure?.();
		}
		return result.response;
	};
}
