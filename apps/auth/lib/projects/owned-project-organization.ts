import type { Pool, PoolClient } from "pg";
import * as z from "zod";
import type { AuthPolicy } from "../auth-policy/policy";
import { isPlatformAdmin } from "../configuration";
import {
	activityOrganizationTarget,
	isControlActivityMutation,
} from "../control/analytics-activity";
import { mutationEventType } from "../control/event-contract";
import type { ControlEventInput } from "../control/types";
import { handleEnrollment } from "../organization-enrollment/enrollment";
import { hasApplicationPermission } from "../organization-enrollment/store";
import type { ProjectSession, ProjectUser } from "./owned-project-engine-store";
import { createProjectEngineStore } from "./owned-project-engine-store";
import {
	hasOrganizationPermission,
	organizationPermissionRequest,
	organizationRolePermissions,
} from "./owned-project-organization-access";
import type {
	OwnedProjectInvitationEmail,
	OwnedProjectInvitationNotification,
} from "./owned-project-organization-email";
import {
	handleOrganizationLifecycle,
	isOrganizationLifecycleRoute,
	organizationLifecycleRoutes,
} from "./owned-project-organization-lifecycle";
import { retryProjectOrganizationTransaction } from "./owned-project-organization-lifecycle-store";
import {
	listProjectOrganizationMembers,
	organizationMembersQuery,
} from "./owned-project-organization-members";
import {
	organizationFailure as failure,
	organizationValidationFailure as invalidBody,
	organizationJson as json,
	organizationAuditErrorCode,
} from "./owned-project-organization-response";
import {
	handleProjectOrganizationRole,
	isOrganizationRoleRoute,
	organizationRoleRoutes,
} from "./owned-project-organization-roles";
import type { InvitationRecord } from "./owned-project-organization-store";
import { projectOrganizations } from "./owned-project-organization-store";
import {
	handleProjectOrganizationTeam,
	isOrganizationTeamRoute,
	organizationTeamRoutes,
} from "./owned-project-organization-teams";
import type { Project } from "./registry";

export interface OrganizationSession {
	token: string;
	user: ProjectUser;
	session: ProjectSession;
	refreshDue: boolean;
}

export interface OwnedProjectOrganizationOptions {
	database: Pool;
	project: Pick<Project, "schemaName">;
	policy: Pick<AuthPolicy, "organizationCreation">;
	currentSession(
		headers: Headers,
		client?: PoolClient,
	): Promise<OrganizationSession | null>;
	trustedRequest(headers: Headers, mutation: boolean): boolean;
	readBody(request: Request): Promise<unknown>;
	auditContext?(
		request: Request,
	): Pick<ControlEventInput, "ipAddress" | "userAgent">;
	/** Null represents the unlimited workspace entitlement. Omission retains the native default. */
	membershipLimit?(client: PoolClient): Promise<number | null>;
	/** Recheck current project restrictions before accepting or reviewing a request. */
	denyEnrollment?(
		client: PoolClient,
		request: Request,
		email: string,
	): Promise<boolean>;
	/** Deliver after the invitation transaction commits. A resend reuses the pending row. */
	invitationEmail?: OwnedProjectInvitationEmail;
	collectActivity?(
		session: ProjectSession,
		organizationId?: string,
	): Promise<void>;
	/** Reissue the existing token with its existing persistence on native cookie-refresh operations. */
	sessionCookies?(request: Request, principal: OrganizationSession): Headers;
	/** Renew the locked browser session within the successful invitation transaction. */
	renewInvitationSession?(
		request: Request,
		client: PoolClient,
		principal: OrganizationSession,
	): Promise<Headers | undefined>;
}

const field = z
	.string()
	.max(2048)
	.refine((value) => !value.includes("\0"));
const requiredField = field.refine(Boolean);
const createInput = z.object({
	name: requiredField,
	slug: requiredField,
	logo: field.nullish(),
	metadata: z.record(z.string(), z.unknown()).optional(),
	keepCurrentActiveOrganization: z.boolean().optional(),
});
const setActiveInput = z.object({
	organizationId: field.nullish(),
	organizationSlug: field.optional(),
});
const organizationQuery = z.object({
	organizationId: field.optional(),
	organizationSlug: field.optional(),
});
const fullQuery = organizationQuery.extend({
	membersLimit: z.coerce.number().int().min(0).optional(),
});
const roleQuery = organizationQuery.extend({ userId: field.optional() });
const checkSlugInput = z.object({ slug: requiredField });
const invitationBody = z.object({ invitationId: requiredField });
const invitationQuery = z.object({ id: requiredField });
const permissionInput = z
	.object({ organizationId: field.optional() })
	.and(
		z.xor([
			z.object({ permissions: organizationPermissionRequest }),
			z.object({ permission: organizationPermissionRequest }),
		]),
	);
const inviteInput = z.object({
	email: field,
	role: z.union([field, z.array(field)]),
	organizationId: field.optional(),
	teamId: z.union([field, z.array(field)]).optional(),
	resend: z.boolean().optional(),
});

const routeMethods = {
	...organizationLifecycleRoutes,
	...organizationRoleRoutes,
	...organizationTeamRoutes,
	"/organization/check-slug": "POST",
	"/organization/create": "POST",
	"/organization/list": "GET",
	"/organization/list-members": "GET",
	"/organization/get-organization": "GET",
	"/organization/get-full-organization": "GET",
	"/organization/get-active-member": "GET",
	"/organization/get-active-member-role": "GET",
	"/organization/set-active": "POST",
	"/organization/get-invitation": "GET",
	"/organization/list-invitations": "GET",
	"/organization/list-user-invitations": "GET",
	"/organization/accept-invitation": "POST",
	"/organization/reject-invitation": "POST",
	"/organization/has-permission": "POST",
	"/organization/invite-member": "POST",
	"/organization/cancel-invitation": "POST",
	"/organization/join-managed": "POST",
	"/organization/enrollment": "POST",
} as const;

type RoutePath = keyof typeof routeMethods;
export function isOrganizationRoute(path: string): path is RoutePath {
	return Object.hasOwn(routeMethods, path);
}

const unauthorized = () => failure(401, "UNAUTHORIZED", "Not authenticated");
const organizationMissing = () =>
	failure(400, "ORGANIZATION_NOT_FOUND", "Organization not found");
const noActiveOrganization = () =>
	failure(400, "NO_ACTIVE_ORGANIZATION", "No active organization");
const membershipRequired = () =>
	failure(
		403,
		"USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION",
		"User is not a member of the organization",
	);
const scopedMembershipRequired = () =>
	failure(
		403,
		"YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION",
		"You are not a member of this organization",
	);
const invitationEmailRequired = () =>
	failure(
		403,
		"EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION",
		"Email verification required to view or list invitations for the session email",
	);
const invitationEmailForMutation = () =>
	failure(
		403,
		"EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION",
		"Email verification required before accepting or rejecting invitation",
	);
const invitationRecipientRequired = () =>
	failure(
		403,
		"YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION",
		"You are not the recipient of the invitation",
	);
const membershipLimitReached = () =>
	failure(
		403,
		"ORGANIZATION_MEMBERSHIP_LIMIT_REACHED",
		"Organization membership limit reached",
	);

function missingInvitation(operation: "read" | "accept" | "reject" | "cancel") {
	return failure(
		400,
		operation === "read" ? "BAD_REQUEST" : "INVITATION_NOT_FOUND",
		operation === "read" || operation === "reject"
			? "Invitation not found!"
			: "Invitation not found",
	);
}

type RealmOrganizations = ReturnType<typeof projectOrganizations>;
type RouteResult =
	| Response
	| {
			response: Response;
			notification: OwnedProjectInvitationNotification & {
				invitation: InvitationRecord;
			};
	  };

const memberMissing = () =>
	failure(400, "MEMBER_NOT_FOUND", "Member not found");
const invalidPermissions = () =>
	failure(500, "INTERNAL_SERVER_ERROR", "Invalid organization permissions.");
const alreadyMember = () =>
	failure(
		400,
		"USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION",
		"User is already a member of this organization",
	);
const teamMissing = () => failure(400, "TEAM_NOT_FOUND", "Team not found");
const managedRestricted = () =>
	failure(
		403,
		"MANAGED_ORGANIZATION",
		"Manage this organization through the application.",
	);

async function nativeManagedActionTarget(
	path: RoutePath,
	input: unknown,
	session: ProjectSession,
	client: PoolClient,
) {
	const direct = auditField(input, "organizationId");
	if (path === "/organization/cancel-invitation") {
		const invitationId = auditField(input, "invitationId");
		return (
			invitationId &&
			(await projectOrganizations(client).invitation(invitationId))
				?.organizationId
		);
	}
	if (path === "/organization/list-team-members") {
		const teamId = auditField(input, "teamId") || session.activeTeamId;
		const result =
			teamId &&
			(await client.query<{ organizationId: string }>(
				'SELECT "organizationId" FROM "team" WHERE id = $1',
				[teamId],
			));
		return result ? result.rows[0]?.organizationId : undefined;
	}
	if (path === "/organization/update-team")
		return (
			auditField(
				(input as { data?: unknown } | null)?.data,
				"organizationId",
			) || session.activeOrganizationId
		);
	return direct || session.activeOrganizationId;
}

async function checkPermission(
	client: PoolClient,
	project: boolean,
	realm: RealmOrganizations,
	input: unknown,
	principal: OrganizationSession,
) {
	const body = permissionInput.safeParse(input);
	if (!body.success) return invalidBody();
	const organizationId =
		body.data.organizationId || principal.session.activeOrganizationId;
	if (!organizationId) return noActiveOrganization();
	const member = await realm.member(principal.user.id, organizationId, true);
	if (!member)
		return failure(
			401,
			"USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION",
			"User is not a member of the organization",
		);
	const roles = organizationRolePermissions(await realm.roles(organizationId));
	if (!roles) return invalidPermissions();
	const permissions =
		"permissions" in body.data ? body.data.permissions : undefined;
	if (
		project &&
		permissions &&
		Object.keys(permissions).some((resource) => resource.startsWith("app."))
	)
		return json({
			error: null,
			success: await hasApplicationPermission(
				client,
				organizationId,
				member.id,
				permissions,
			),
		});
	return json({
		error: null,
		success: hasOrganizationPermission(roles, member.role, permissions),
	});
}

type InvitationActor = {
	user: Pick<ProjectUser, "id" | "name" | "email">;
	session?: Pick<ProjectSession, "activeOrganizationId">;
};

/** Issue or renew an invitation inside the caller's realm transaction. Send email after commit. */
export async function issueInvitation(
	realm: RealmOrganizations,
	input: unknown,
	principal: InvitationActor,
): Promise<RouteResult> {
	const parsed = inviteInput.safeParse(input);
	if (!parsed.success) return invalidBody();
	const body = parsed.data;
	const organizationId =
		body.organizationId || principal.session?.activeOrganizationId;
	if (!organizationId) return organizationMissing();
	const email = body.email.toLowerCase();
	if (!z.email().safeParse(email).success)
		return failure(400, "INVALID_EMAIL", "Invalid email");
	// Serialize the pending quota and duplicate check with other invitation writers for this organization.
	const organization = await realm.organization(organizationId, "id", "write");
	const member = await realm.member(principal.user.id, organizationId, true);
	if (!member) return memberMissing();
	const roles = organizationRolePermissions(
		await realm.roles(organizationId, true),
	);
	if (!roles) return invalidPermissions();
	if (
		!hasOrganizationPermission(roles, member.role, { invitation: ["create"] })
	)
		return failure(
			403,
			"YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION",
			"You are not allowed to invite users to this organization",
		);
	const role = Array.isArray(body.role) ? body.role.join(",") : body.role;
	const requestedRoles = role
		.split(",")
		.map((part) => part.trim())
		.filter(Boolean);
	const unknownRoles = requestedRoles.filter((part) => !roles.has(part));
	// The installed unknown-role rejection has no HTTP code, so its event uses the default failure code.
	if (!requestedRoles.length || unknownRoles.length)
		return failure(
			400,
			"BAD_REQUEST",
			unknownRoles.length
				? `Role not found: ${unknownRoles.join(", ")}`
				: "Role not found",
			unknownRoles.length ? "AUTHENTICATION_FAILED" : undefined,
		);
	if (
		requestedRoles.includes("owner") &&
		!member.role
			.split(",")
			.map((part) => part.trim())
			.includes("owner")
	)
		return failure(
			403,
			"YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE",
			"You are not allowed to invite a user with this role",
		);
	if (await realm.memberByEmail(organizationId, email)) return alreadyMember();
	const existing = await realm.pendingInvitation(organizationId, email);
	if (existing && !body.resend)
		return failure(
			400,
			"USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION",
			"User is already invited to this organization",
		);
	if (!organization) return organizationMissing();
	if (existing) {
		const invitation = await realm.renewInvitation(existing.id);
		if (!invitation) return missingInvitation("cancel");
		return {
			response: json(invitation),
			notification: { invitation, organization, inviter: principal.user },
		};
	}
	if ((await realm.pendingInvitationCount(organizationId)) >= 100)
		return failure(403, "INVITATION_LIMIT_REACHED", "Invitation limit reached");
	const teamIds =
		typeof body.teamId === "string" ? [body.teamId] : (body.teamId ?? []);
	if (teamIds.some((id) => id.includes(",")))
		return failure(
			400,
			"INVALID_TEAM_ID",
			"Team id contains a reserved character",
		);
	if (
		body.teamId &&
		!(await realm.lockTeamIds(organizationId, [...new Set(teamIds)]))
	)
		return teamMissing();
	const invitation = await realm.createInvitation({
		organizationId,
		email,
		role,
		teamIds,
		inviterId: principal.user.id,
	});
	return {
		response: json(invitation),
		notification: { invitation, organization, inviter: principal.user },
	};
}

/** Cancel a pending invitation after checking the inviter's current organization permissions. */
export async function cancelInvitation(
	realm: RealmOrganizations,
	input: unknown,
	principal: InvitationActor,
) {
	const body = invitationBody.safeParse(input);
	if (!body.success) return invalidBody();
	const candidate = await realm.invitation(body.data.invitationId);
	if (!candidate) return missingInvitation("cancel");
	const organization = await realm.organization(
		candidate.organizationId,
		"id",
		true,
	);
	const member = await realm.member(
		principal.user.id,
		candidate.organizationId,
		true,
	);
	if (!member) return memberMissing();
	const roles = organizationRolePermissions(
		await realm.roles(candidate.organizationId, true),
	);
	if (!roles) return invalidPermissions();
	if (
		!hasOrganizationPermission(roles, member.role, { invitation: ["cancel"] })
	)
		return failure(
			403,
			"YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION",
			"You are not allowed to cancel this invitation",
		);
	if (!organization) return organizationMissing();
	const current = await realm.invitation(candidate.id, true);
	if (!current || current.organizationId !== candidate.organizationId)
		return missingInvitation("cancel");
	if (current.status === "canceled") {
		const { expired: _expired, ...invitation } = current;
		return json(invitation);
	}
	const canceled = await realm.setInvitationStatus(current.id, "canceled");
	return canceled ? json(canceled) : missingInvitation("cancel");
}

function parseQuery(request: Request) {
	return Object.fromEntries(new URL(request.url).searchParams);
}

const organizationAuditTargets: Partial<
	Record<RoutePath, "invitation" | "member" | "team">
> = {
	"/organization/cancel-invitation": "invitation",
	"/organization/accept-invitation": "invitation",
	"/organization/reject-invitation": "invitation",
	"/organization/update-member-role": "member",
	"/organization/update-team": "team",
	"/organization/remove-team": "team",
	"/organization/add-team-member": "team",
	"/organization/remove-team-member": "team",
};

function auditField(value: unknown, key: string) {
	const fieldValue =
		value && typeof value === "object"
			? (value as Record<string, unknown>)[key]
			: undefined;
	return typeof fieldValue === "string" &&
		fieldValue &&
		!fieldValue.includes("\0")
		? fieldValue
		: undefined;
}

async function organizationMutationEvent(
	client: PoolClient,
	path: RoutePath,
	type: string,
	input: unknown,
	response: Response,
): Promise<ControlEventInput> {
	const body: unknown = await response
		.clone()
		.json()
		.catch(() => undefined);
	const targetTable = organizationAuditTargets[path];
	const teamMembership =
		path === "/organization/add-team-member" ||
		path === "/organization/remove-team-member";
	const userId = teamMembership ? auditField(input, "userId") : undefined;
	const targetId =
		userId || (targetTable && auditField(input, `${targetTable}Id`));
	let organizationId =
		(path === "/organization/create"
			? undefined
			: auditField(input, "organizationId")) ||
		auditField(body, "organizationId");
	if (!organizationId && targetId && targetTable && !userId) {
		const { rows } = await client.query<{ organizationId: string }>(
			`SELECT "organizationId" FROM "${targetTable}" WHERE id=$1`,
			[targetId],
		);
		organizationId = rows[0]?.organizationId;
	}
	// The installed browser organization middleware does not set the control hook's actor.
	const errorCode =
		organizationAuditErrorCode(response) ?? auditField(body, "code");
	return {
		type,
		outcome: response.ok ? "success" : "failure",
		userId,
		targetId,
		organizationId,
		metadata: {
			path,
			...(!response.ok && { errorCode: errorCode || "AUTHENTICATION_FAILED" }),
		},
	};
}

/** Handle project organization operations after the normal owned-engine origin and session checks. */
export function createOwnedProjectOrganizationHttp(
	options: OwnedProjectOrganizationOptions,
) {
	const store = createProjectEngineStore(
		options.database,
		options.project.schemaName,
	);

	async function lockPrincipal(
		client: PoolClient,
		request: Request,
		principal: OrganizationSession,
	) {
		const lockedUser = await projectOrganizations(client).lockActor(
			principal.user.id,
		);
		if (
			!lockedUser ||
			!(await store.lockSession(
				client,
				principal.token,
				principal.user.id,
				false,
			))
		)
			return null;
		return options.currentSession(request.headers, client);
	}

	return async (
		path: string,
		request: Request,
	): Promise<Response | undefined> => {
		if (!isOrganizationRoute(path) || routeMethods[path] !== request.method)
			return;
		const mutation = request.method === "POST";
		if (!options.trustedRequest(request.headers, mutation))
			return failure(
				403,
				"FORBIDDEN",
				"This authentication request is not permitted.",
			);
		const input = mutation
			? await options.readBody(request)
			: path === "/organization/list-members"
				? organizationMembersQuery(request)
				: parseQuery(request);
		try {
			let activitySession: ProjectSession | undefined;
			const captureActivity =
				options.collectActivity &&
				isControlActivityMutation(path, request.method) &&
				!request.headers.has("authorization");
			const runTransaction =
				mutation &&
				(isOrganizationLifecycleRoute(path) ||
					isOrganizationRoleRoute(path) ||
					isOrganizationTeamRoute(path) ||
					path === "/organization/accept-invitation" ||
					path === "/organization/enrollment" ||
					path === "/organization/join-managed")
					? <T>(work: (client: PoolClient) => Promise<T>) =>
							retryProjectOrganizationTransaction(() => store.transaction(work))
					: store.transaction;
			async function dispatch(client: PoolClient): Promise<RouteResult> {
				if (
					path === "/organization/list-user-invitations" &&
					new URL(request.url).searchParams.get("email")
				)
					return failure(
						400,
						"BAD_REQUEST",
						"User email cannot be passed for client side API calls.",
					);
				const observed = await options.currentSession(request.headers, client);
				if (!observed)
					return path === "/organization/list-user-invitations"
						? failure(
								400,
								"BAD_REQUEST",
								"Missing session headers, or email query parameter.",
							)
						: unauthorized();
				// A stale full-organization selection can clear the active organization, as on the native route.
				const principal =
					(mutation &&
						path !== "/organization/check-slug" &&
						path !== "/organization/has-permission") ||
					path === "/organization/get-full-organization" ||
					path === "/organization/get-organization"
						? await lockPrincipal(client, request, observed)
						: observed;
				if (!principal) return unauthorized();
				const realm = projectOrganizations(client);
				const { user, session } = principal;
				if (captureActivity && !user.isAnonymous) activitySession = session;
				if (
					(isOrganizationLifecycleRoute(path) &&
						path !== "/organization/leave") ||
					isOrganizationRoleRoute(path) ||
					(isOrganizationTeamRoute(path) &&
						path !== "/organization/list-user-teams") ||
					path === "/organization/invite-member" ||
					path === "/organization/cancel-invitation" ||
					path === "/organization/list-invitations" ||
					path === "/organization/has-permission"
				) {
					const target = await nativeManagedActionTarget(
						path,
						input,
						session,
						client,
					);
					if (target && (await realm.managedPolicy(target)))
						return path === "/organization/has-permission"
							? json({ error: null, success: false })
							: managedRestricted();
				}
				if (isOrganizationLifecycleRoute(path))
					return handleOrganizationLifecycle(path, realm, principal, input);
				if (isOrganizationRoleRoute(path))
					return handleProjectOrganizationRole(
						path,
						client,
						realm,
						principal,
						input,
					);
				if (isOrganizationTeamRoute(path))
					return handleProjectOrganizationTeam(
						path,
						client,
						realm,
						principal,
						input,
						() => options.sessionCookies?.(request, principal),
					);

				switch (path) {
					case "/organization/enrollment":
						return handleEnrollment(client, principal, input, request, options);
					case "/organization/join-managed": {
						const body = z
							.strictObject({ organizationId: requiredField })
							.safeParse(input);
						if (!body.success) return invalidBody();
						if (
							!user.emailVerified ||
							user.isAnonymous ||
							request.headers.has("allauth-backend-key")
						)
							return invitationEmailForMutation();
						const { organizationId } = body.data;
						if (!(await realm.organization(organizationId, "id", "write")))
							return organizationMissing();
						const policy = await realm.managedPolicy(organizationId);
						if (!policy) return organizationMissing();
						const existing = await realm.member(user.id, organizationId, true);
						if (existing) {
							const { user: _actor, ...member } = existing;
							return json({ member });
						}
						if (policy !== "open") return managedRestricted();
						const excluded = await client.query(
							'SELECT 1 FROM "allauthManagedOrganizationExclusion" WHERE "organizationId" = $1 AND "userId" = $2',
							[organizationId, user.id],
						);
						if (excluded.rowCount) return managedRestricted();
						await realm.lockMemberBudget(organizationId);
						const limit = options.membershipLimit
							? await options.membershipLimit(client)
							: 100;
						if (
							limit !== null &&
							(await realm.memberCount(organizationId)) >= limit
						)
							return membershipLimitReached();
						await realm.allowManagedWrite(organizationId);
						const member = await realm.insertMember(
							organizationId,
							user.id,
							"member",
						);
						await store.recordEvent(client, {
							type: "organization.member.added",
							outcome: "success",
							actorId: user.id,
							userId: user.id,
							organizationId,
							targetId: member.id,
						});
						return json({ member });
					}
					case "/organization/has-permission":
						return checkPermission(
							client,
							options.project.schemaName !== "public",
							realm,
							input,
							principal,
						);
					case "/organization/invite-member":
						return issueInvitation(realm, input, principal);
					case "/organization/cancel-invitation":
						return cancelInvitation(realm, input, principal);
					case "/organization/list":
						return json(await realm.list(user.id));
					case "/organization/list-members":
						return listProjectOrganizationMembers(
							client,
							realm,
							principal,
							input,
						);
					case "/organization/check-slug": {
						const body = checkSlugInput.safeParse(input);
						if (!body.success) return invalidBody();
						return (await realm.organization(body.data.slug, "slug"))
							? failure(
									400,
									"ORGANIZATION_SLUG_ALREADY_TAKEN",
									"Organization slug already taken",
								)
							: json({ status: true });
					}
					case "/organization/create": {
						const body = createInput.safeParse(input);
						if (!body.success) return invalidBody();
						const policy = options.policy.organizationCreation;
						if (
							policy === "disabled" ||
							(policy === "admins-only"
								? !isPlatformAdmin({
										...user,
										role: user.role ?? undefined,
										banned: user.banned ?? undefined,
									})
								: !user.emailVerified)
						)
							return failure(
								403,
								"YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION",
								"You are not allowed to create a new organization",
							);
						const created = await realm.create(body.data, user.id);
						if (!created)
							return failure(
								400,
								"ORGANIZATION_ALREADY_EXISTS",
								"Organization already exists",
							);
						if (
							!body.data.keepCurrentActiveOrganization &&
							!(await realm.updateActive(
								session.id,
								user.id,
								created.organization.id,
								created.teamId,
							))
						)
							throw unauthorized();
						return json({
							...created.organization,
							metadata: body.data.metadata,
							members: [created.owner],
						});
					}
					case "/organization/get-organization":
					case "/organization/get-full-organization": {
						const query = fullQuery.safeParse(input);
						if (!query.success) return invalidBody();
						const selected =
							query.data.organizationSlug ||
							query.data.organizationId ||
							session.activeOrganizationId;
						if (!selected) return json(null);
						const organization = await realm.organization(
							selected,
							query.data.organizationSlug ? "slug" : "id",
						);
						if (!organization) return organizationMissing();
						if (!(await realm.member(user.id, organization.id, true))) {
							await realm.updateActive(session.id, user.id, null);
							return membershipRequired();
						}
						if (path === "/organization/get-organization")
							return json(organization);
						if (await realm.managedPolicy(organization.id))
							return json({
								...organization,
								members: [],
								invitations: [],
								teams: [],
							});
						return json(
							await realm.full(organization, query.data.membersLimit || 100),
						);
					}
					case "/organization/get-active-member": {
						if (!session.activeOrganizationId) return noActiveOrganization();
						const member = await realm.member(
							user.id,
							session.activeOrganizationId,
						);
						return member
							? json(member)
							: failure(400, "MEMBER_NOT_FOUND", "Member not found");
					}
					case "/organization/get-active-member-role": {
						const query = roleQuery.safeParse(input);
						if (!query.success) return invalidBody();
						const { organizationSlug, organizationId, userId } = query.data;
						const scoped = organizationSlug
							? await realm.organization(organizationSlug, "slug")
							: null;
						if (organizationSlug && !scoped) return organizationMissing();
						const selected =
							scoped?.id || organizationId || session.activeOrganizationId;
						if (!selected) return noActiveOrganization();
						const actor = await realm.member(user.id, selected, true);
						if (!actor) return scopedMembershipRequired();
						if (
							userId &&
							userId !== user.id &&
							(await realm.managedPolicy(selected))
						)
							return managedRestricted();
						const subject =
							userId && userId !== user.id
								? await realm.member(userId, selected)
								: actor;
						return subject
							? json({ role: subject.role })
							: scopedMembershipRequired();
					}
					case "/organization/set-active": {
						const body = setActiveInput.safeParse(input);
						if (!body.success) return invalidBody();
						const { organizationId, organizationSlug } = body.data;
						if (organizationId === null) {
							if (!session.activeOrganizationId) return json(null);
							if (!(await realm.updateActive(session.id, user.id, null)))
								return unauthorized();
							return json(
								null,
								200,
								options.sessionCookies?.(request, principal),
							);
						}
						const selected =
							organizationId ||
							organizationSlug ||
							session.activeOrganizationId;
						if (!selected) return json(null);
						const bySlug = !organizationId && Boolean(organizationSlug);
						const organization = await realm.organization(
							selected,
							bySlug ? "slug" : "id",
							true,
						);
						if (bySlug && !organization) return organizationMissing();
						if (
							!(await realm.member(user.id, organization?.id ?? selected, true))
						) {
							await realm.updateActive(session.id, user.id, null);
							return membershipRequired();
						}
						if (!organization) return organizationMissing();
						if (
							!(await realm.updateActive(session.id, user.id, organization.id))
						)
							return unauthorized();
						return json(
							organization,
							200,
							options.sessionCookies?.(request, principal),
						);
					}
					case "/organization/list-user-invitations":
						return user.emailVerified
							? json(await realm.listUserInvitations(user.email))
							: invitationEmailRequired();
					case "/organization/list-invitations": {
						const query = organizationQuery.safeParse(input);
						if (!query.success) return invalidBody();
						const selected =
							query.data.organizationId || session.activeOrganizationId;
						if (!selected)
							return failure(400, "BAD_REQUEST", "Organization ID is required");
						if (!(await realm.member(user.id, selected, true)))
							return failure(
								403,
								"FORBIDDEN",
								"You are not a member of this organization",
							);
						return json(await realm.listInvitations(selected));
					}
					case "/organization/get-invitation": {
						const query = invitationQuery.safeParse(input);
						if (!query.success) return invalidBody();
						const found = await realm.invitation(query.data.id);
						if (!found || found.status !== "pending" || found.expired)
							return missingInvitation("read");
						if (found.email.toLowerCase() !== user.email.toLowerCase())
							return invitationRecipientRequired();
						if (!user.emailVerified) return invitationEmailRequired();
						const organization = await realm.organization(
							found.organizationId,
							"id",
						);
						if (!organization) return organizationMissing();
						const inviter = await realm.member(
							found.inviterId,
							found.organizationId,
							true,
						);
						if (!inviter)
							return failure(
								400,
								"INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION",
								"Inviter is no longer a member of the organization",
							);
						const { expired: _expired, ...invitation } = found;
						return json({
							...invitation,
							organizationName: organization.name,
							organizationSlug: organization.slug,
							inviterEmail: inviter.user.email,
						});
					}
					case "/organization/accept-invitation":
					case "/organization/reject-invitation": {
						const body = invitationBody.safeParse(input);
						if (!body.success) return invalidBody();
						const accept = path === "/organization/accept-invitation";
						const action = accept ? "accept" : "reject";
						const candidate = await realm.invitation(body.data.invitationId);
						if (
							!candidate ||
							candidate.status !== "pending" ||
							(accept && candidate.expired)
						)
							return missingInvitation(action);
						if (candidate.email.toLowerCase() !== user.email.toLowerCase())
							return invitationRecipientRequired();
						if (!user.emailVerified) return invitationEmailForMutation();
						if (
							!(await realm.organization(candidate.organizationId, "id", true))
						)
							return organizationMissing();
						const invitation = await realm.invitation(candidate.id, true);
						if (
							!invitation ||
							invitation.organizationId !== candidate.organizationId ||
							invitation.status !== "pending" ||
							(accept && invitation.expired)
						)
							return missingInvitation(action);
						if (invitation.email.toLowerCase() !== user.email.toLowerCase())
							return invitationRecipientRequired();
						if (!accept)
							return json({
								invitation: await realm.setInvitationStatus(
									invitation.id,
									"rejected",
								),
								member: null,
							});
						if (!invitation.role) return missingInvitation("accept");
						const managed = await realm.managedPolicy(
							invitation.organizationId,
						);
						if (managed) {
							const invitedBy = await realm.member(
								invitation.inviterId,
								invitation.organizationId,
								true,
							);
							const roles = invitedBy?.role.split(",") ?? [];
							if (
								!["member", "admin"].includes(invitation.role) ||
								(!roles.includes("owner") &&
									(invitation.role !== "member" || !roles.includes("admin")))
							)
								return managedRestricted();
						}
						const invitedTeams = invitation.teamId
							? invitation.teamId.split(",")
							: [];
						const teamIds = [...new Set(invitedTeams)];
						if (
							teamIds.length &&
							!(await realm.lockTeamIds(invitation.organizationId, teamIds))
						)
							return teamMissing();
						await realm.lockMemberBudget(invitation.organizationId);
						const limit = options.membershipLimit
							? await options.membershipLimit(client)
							: 100;
						if (
							limit !== null &&
							(await realm.memberCount(invitation.organizationId)) >= limit
						)
							return membershipLimitReached();
						if (await realm.member(user.id, invitation.organizationId, true))
							return alreadyMember();
						for (const teamId of teamIds)
							await realm.addTeamMember(teamId, user.id);
						if (managed)
							await realm.allowManagedWrite(invitation.organizationId);
						const member = await realm.insertMember(
							invitation.organizationId,
							user.id,
							invitation.role,
						);
						const accepted = await realm.setInvitationStatus(
							invitation.id,
							"accepted",
						);
						if (!accepted) throw missingInvitation("accept");
						if (managed)
							await client.query(
								'DELETE FROM "allauthManagedOrganizationExclusion" WHERE "organizationId" = $1 AND "userId" = $2',
								[invitation.organizationId, user.id],
							);
						const activeTeam =
							invitedTeams.length === 1 ? invitedTeams[0] : undefined;
						if (
							!(await realm.updateActive(
								session.id,
								user.id,
								invitation.organizationId,
								activeTeam,
							))
						)
							throw unauthorized();
						const headers =
							(await options.renewInvitationSession?.(
								request,
								client,
								principal,
							)) ??
							(activeTeam
								? options.sessionCookies?.(request, principal)
								: undefined);
						return json({ invitation: accepted, member }, 200, headers);
					}
				}
				throw new Error(`Missing project organization handler for ${path}`);
			}
			const eventType = mutation ? mutationEventType(path) : undefined;
			const result = await runTransaction(async (client) => {
				const result = await dispatch(client);
				if (eventType) {
					const response =
						result instanceof Response ? result : result.response;
					await store.recordEvent(client, {
						...(await organizationMutationEvent(
							client,
							path,
							eventType,
							input,
							response,
						)),
						...options.auditContext?.(request),
					});
				}
				return result;
			});
			const response = result instanceof Response ? result : result.response;
			if (activitySession && response.ok) {
				const body: unknown = await response
					.clone()
					.json()
					.catch(() => undefined);
				await options.collectActivity?.(
					activitySession,
					activityOrganizationTarget(path, input, body),
				);
			}
			if (result instanceof Response) return result;
			try {
				await options.invitationEmail?.send(result.notification);
			} catch {
				options.invitationEmail?.onFailure?.();
			}
			return result.response;
		} catch (error) {
			if (error instanceof Response) return error;
			if (
				path === "/organization/update" &&
				error &&
				typeof error === "object" &&
				"code" in error &&
				error.code === "23505" &&
				"constraint" in error &&
				error.constraint === "organization_slug_key"
			)
				return failure(
					400,
					"ORGANIZATION_SLUG_ALREADY_TAKEN",
					"Organization slug already taken",
				);
			if (
				error &&
				typeof error === "object" &&
				"code" in error &&
				error.code === "PAA01"
			)
				return failure(
					403,
					"ORGANIZATION_MEMBER_LIMIT_REACHED",
					"Free organisations include up to 20 members. Upgrade this workspace to Pro to add more.", // cspell:ignore organisations
				);
			throw error;
		}
	};
}
