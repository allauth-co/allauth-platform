import type { AllAuthPasskey } from "./client-passkeys";
import { createPasskeyActions } from "./client-passkeys";
import type {
	ClientQuery,
	ClientQueryOptions,
	ClientResult,
	QueryState,
} from "./client-query";
import { createClientQuery } from "./client-query";
import { authError, proxyBasePath } from "./helpers";

export type { AllAuthPasskey } from "./client-passkeys";
export type { AllAuthClientError } from "./client-query";

/** JSON attributes chosen by an application for display to its users. */
export type AllAuthPublicMetadata =
	| null
	| boolean
	| number
	| string
	| AllAuthPublicMetadata[]
	| { [key: string]: AllAuthPublicMetadata };

/** The user returned by the cookie-only AllAuth API. */
export type AllAuthUser = {
	id: string;
	name: string;
	email: string;
	emailVerified: boolean;
	username?: string | null;
	displayUsername?: string | null;
	isAnonymous?: boolean | null;
	/** Application-owned public attributes. Private metadata is never exposed. */
	publicMetadata?: AllAuthPublicMetadata;
	image?: string | null;
	twoFactorEnabled?: boolean | null;
	createdAt?: string;
	updatedAt?: string;
};

/** Session details without a browser-readable session credential. */
export type AllAuthSession = {
	user: AllAuthUser;
	session: {
		id: string;
		userId: string;
		createdAt: string;
		updatedAt: string;
		expiresAt: string;
		activeOrganizationId?: string | null;
		activeTeamId?: string | null;
		ipAddress?: string | null;
		userAgent?: string | null;
	};
};

export type AllAuthOrganization = {
	id: string;
	name: string;
	slug: string;
	logo?: string | null;
	createdAt?: string;
	metadata?: unknown;
};

export type AllAuthOrganizationMember = {
	id: string;
	userId: string;
	organizationId: string;
	role: string;
	createdAt?: string;
};

export type AllAuthInvitation = {
	id: string;
	organizationId: string;
	email: string;
	role: string;
	status: string;
	expiresAt: string;
	inviterId?: string;
	teamId?: string | null;
};

export type AllAuthTeam = {
	id: string;
	organizationId: string;
	name: string;
	createdAt?: string;
	updatedAt?: string | null;
};
export type AllAuthTeamMember = {
	id: string;
	teamId: string;
	userId: string;
	createdAt?: string;
};
export type AllAuthOrganizationRole = {
	id: string;
	organizationId: string;
	role: string;
	permission: Record<string, string[]>;
	createdAt?: string;
	updatedAt?: string | null;
};
export type AllAuthPermissions = Record<string, readonly string[]>;

type FullOrganization = AllAuthOrganization & {
	members: AllAuthOrganizationMember[];
	invitations: AllAuthInvitation[];
	teams: AllAuthTeam[];
};
type MemberWithUser = AllAuthOrganizationMember & {
	user: Pick<AllAuthUser, "id" | "name" | "email" | "image">;
};
type ActiveMemberRole = { role: string };
type SessionQuery = { disableCookieCache?: boolean; disableRefresh?: boolean };
/** Latest session data, loading flags and any error reported by the signed proxy. */
export type AllAuthSessionState = QueryState<AllAuthSession, SessionQuery>;
type ReadStore = <T>(
	subscribe: (listener: () => void) => () => void,
	read: () => T,
	readServer: () => T,
) => T;
type Status = { status: boolean };
type Redirect = { url?: string; redirect?: boolean };
/** A pending sign-in still needs one or more steps before a session can be issued. */
export type AllAuthSessionTaskName =
	| "verify-sms"
	| "select-organization"
	| "enroll-mfa";
/** Read-only status returned by the project while its HTTP-only task cookie is active. */
export type AllAuthSessionTask =
	| { sessionTaskRedirect: true; task: "verify-sms"; suffix: string }
	| {
			sessionTaskRedirect: true;
			task: "select-organization";
			organizations: { id: string; name: string }[];
			hasMore: boolean;
	  }
	| {
			sessionTaskRedirect: true;
			task: "enroll-mfa";
			passwordRequired: boolean;
	  };
/** A single display of the authenticator secret and recovery codes. Keep in memory only. */
export type AllAuthTaskEnrollment = {
	method: "totp";
	totpURI: string;
	backupCodes: string[];
};
/** Verified contacts are separate from the current primary sign-in address. */
export type AllAuthProfileEmails = {
	primary: string;
	addresses: { id: string; email: string; verifiedAt: string }[];
	canPromote: boolean;
};
/** Start a session-bound profile change. A promotion needs both mailbox codes. */
export type AllAuthProfileEmailRequest =
	| { action: "add"; email: string }
	| { action: "promote" | "remove"; id: string };
/** A remembered browser, distinct from the active session. */
export type AllAuthTrustedDevice = {
	id: string;
	kind: "recognized" | "mfa";
	current: boolean;
	createdAt: string;
	lastSeenAt: string | null;
	expiresAt: string;
};
/** Page of device registrations and the account's supported reverification method. */
export type AllAuthDeviceSecurity = {
	devices: AllAuthTrustedDevice[];
	hasMore: boolean;
	reverification: {
		fresh: boolean;
		seconds: number;
		method: "password" | "password-totp" | "sign-in";
	};
};
type Pending = { sessionTaskRedirect?: boolean; task?: AllAuthSessionTaskName };
type Authentication = Redirect &
	Pending & {
		user?: AllAuthUser;
		twoFactorRedirect?: boolean;
		twoFactorMethods?: string[];
	};
type SocialInput = {
	provider: string;
	callbackURL?: string;
	newUserCallbackURL?: string;
	errorCallbackURL?: string;
	disableRedirect?: boolean;
	scopes?: string[];
	loginHint?: string;
	requestSignUp?: boolean;
	additionalData?: Record<string, unknown>;
	additionalParams?: Record<string, string>;
	idToken?: {
		token: string;
		nonce?: string;
		accessToken?: string;
		refreshToken?: string;
		expiresAt?: number;
	};
};
type SignupInput = {
	name: string;
	email: string;
	password: string;
	image?: string;
	callbackURL?: string;
	rememberMe?: boolean;
	username?: string;
	displayUsername?: string;
};
type InvitationResult = {
	invitation: AllAuthInvitation;
	member: AllAuthOrganizationMember;
};
type UserInvitation = AllAuthInvitation & {
	organizationName: string;
	organizationSlug?: string;
	inviterEmail?: string;
};
type RoleSelector =
	| { roleId: string; roleName?: never }
	| { roleName: string; roleId?: never };
type OrgScope = { organizationId?: string };
type TeamScope = OrgScope & { teamId: string };
type TeamMemberInput = TeamScope & { userId: string };
type FactorInput = { code: string; trustDevice?: boolean };
type OtpPurpose =
	| "sign-in"
	| "email-verification"
	| "forget-password"
	| "change-email";
type ClientFetchOptions = Pick<ClientQueryOptions, "headers" | "signal">;
type WithFetchOptions = { fetchOptions?: ClientFetchOptions };
type RequestOptions = ClientQueryOptions & {
	body?: object;
	method?: "GET" | "POST";
};

/** Read permissions that a task owner may approve once each. */
export type AllAuthTaskScope =
	| "allauth.profile.read"
	| "allauth.organizations.read"
	| "allauth.sessions.summary";

/** An agent request for review. Treat names and reasons as untrusted text. */
export interface AllAuthAgentTask {
	task_id: string;
	agent_id: string;
	agent_name: string;
	host_name: string;
	reason: string;
	capabilities: AllAuthTaskScope[];
	executed: AllAuthTaskScope[];
	created_at: string;
	expires_at: string;
	status:
		| "pending"
		| "approved"
		| "denied"
		| "revoked"
		| "expired"
		| "completed";
}

/** An account already signed in on this browser. Refresh handles after switching. */
export interface AllAuthDeviceAccount {
	handle: string;
	current: boolean;
	email: string;
	name: string;
}

const sessionActions = new Set([
	"profile/emails/verify",
	"sign-out",
	"update-user",
	"sign-up/email",
	"sign-in/email",
	"sign-in/username",
	"sign-in/anonymous",
	"sign-in/email-otp",
	"verify-email",
	"email-otp/verify-email",
	"delete-user",
	"delete-anonymous-user",
	"change-email",
	"change-password",
	"passkey/verify-authentication",
	"organization/set-active",
	"organization/set-active-team",
	"organization/create",
	"organization/delete",
	"organization/remove-member",
	"organization/leave",
	"organization/accept-invitation",
]);
const organizationListActions = new Set([
	"organization/join-managed",
	"organization/enrollment",
	"organization/create",
	"organization/update",
	"organization/delete",
	"organization/leave",
	"organization/remove-member",
	"organization/accept-invitation",
]);
const identityActions = new Set([
	"session-tasks/verify-sms",
	"sign-up/phone-number",
	"session-tasks/select-organization",
	"session-tasks/verify-mfa",
	"sdk/device-accounts/switch",
	"sign-in/phone-number",
	"sign-in/email",
	"sign-in/username",
	"sign-in/anonymous",
	"sign-in/email-otp",
	"sign-up/email",
	"passkey/verify-authentication",
	"sign-out",
	"delete-user",
	"delete-anonymous-user",
]);
const passkeyListActions = new Set([
	"passkey/verify-registration",
	"passkey/delete-passkey",
	"passkey/update-passkey",
]);

function record(value: unknown): Record<string, unknown> | null {
	return value && typeof value === "object" && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

// Never accept a redirect, a mismatched user or an out-of-sequence result as a completed task.
function validTaskResult(
	endpoint: string,
	data: Record<string, unknown> | null,
) {
	if (!data || data.redirect || data.twoFactorRedirect) return false;
	if (data.sessionTaskRedirect === true) {
		if (data.session || data.user || data.cancelled) return false;
		if (endpoint === "session-tasks/status" && data.task === "verify-sms")
			return typeof data.suffix === "string" && /^\d{4}$/.test(data.suffix);
		if (
			(endpoint === "session-tasks/status" ||
				endpoint === "session-tasks/verify-sms") &&
			data.task === "select-organization"
		)
			return (
				Array.isArray(data.organizations) &&
				data.organizations.every(
					(item) =>
						typeof item?.id === "string" && typeof item?.name === "string",
				) &&
				typeof data.hasMore === "boolean"
			);
		return (
			(endpoint === "session-tasks/status" ||
				endpoint === "session-tasks/verify-sms" ||
				endpoint === "session-tasks/select-organization") &&
			data.task === "enroll-mfa" &&
			typeof data.passwordRequired === "boolean"
		);
	}
	if (data.cancelled)
		return (
			endpoint === "session-tasks/cancel" &&
			data.cancelled === true &&
			!data.session &&
			!data.user
		);
	if (endpoint === "session-tasks/start-mfa")
		return (
			!data.session &&
			!data.user &&
			data.method === "totp" &&
			typeof data.totpURI === "string" &&
			data.totpURI.startsWith("otpauth://totp/") &&
			Array.isArray(data.backupCodes) &&
			data.backupCodes.length > 0 &&
			data.backupCodes.every(
				(value) => typeof value === "string" && value.length > 0,
			)
		);
	const session = record(data.session),
		user = record(data.user);
	return (
		(endpoint === "session-tasks/verify-mfa" ||
			endpoint === "session-tasks/verify-sms" ||
			endpoint === "session-tasks/select-organization") &&
		typeof session?.id === "string" &&
		!!session.id &&
		typeof user?.id === "string" &&
		!!user.id &&
		user.id === session.userId
	);
}

function requestFailure(aborted: boolean): ClientResult<never> {
	return {
		data: null,
		error: {
			code: aborted ? "REQUEST_ABORTED" : "NETWORK_ERROR",
			status: 0,
			statusText: "",
			message: aborted
				? "The request was cancelled."
				: "Could not reach AllAuth. Please try again.",
		},
	};
}

function navigate(value: unknown, appOrigin: string) {
	if (typeof value !== "string" || typeof window === "undefined") return;
	try {
		const target = new URL(value, appOrigin);
		if (
			(target.protocol === "https:" || target.origin === appOrigin) &&
			!target.username &&
			!target.password
		) {
			window.location.assign(target.href);
		}
	} catch {
		// A malformed continuation should not navigate the embedding app.
	}
}

function listenForSessionUpdates(
	path: string,
	refresh: () => void,
	invalidate: () => void,
) {
	if (typeof window === "undefined") return () => {};
	const visible = () => {
		if (document.visibilityState === "visible" && navigator.onLine !== false)
			refresh();
	};
	const storage = (event: StorageEvent) => {
		if (
			event.key === `allauth:session:${path}` ||
			event.key === "better-auth.message"
		)
			invalidate();
	};
	document.addEventListener("visibilitychange", visible);
	window.addEventListener("online", visible);
	window.addEventListener("storage", storage);
	return () => {
		document.removeEventListener("visibilitychange", visible);
		window.removeEventListener("online", visible);
		window.removeEventListener("storage", storage);
	};
}

/** Create a cookie-only client whose requests stay within the app's signed proxy. */
export function createBrowserClient(
	basePath: string,
	onTwoFactorRedirect: (methods?: string[]) => void,
	useStore: ReadStore = (_, read) => read(),
	reactVersion?: string,
	onSessionTaskRedirect?: (task?: AllAuthSessionTaskName) => void,
) {
	const path = proxyBasePath(basePath);

	async function request<T>(
		endpoint: string,
		options: RequestOptions = {},
	): Promise<ClientResult<T>> {
		if (options.signal?.aborted) return requestFailure(true);
		const origin =
			typeof window === "undefined"
				? "http://localhost"
				: window.location.origin;
		const url = new URL(`${path}/${endpoint}`, origin);
		if (url.origin !== origin || !url.pathname.startsWith(`${path}/`)) {
			throw new Error("AllAuth requests must use the app's same-origin proxy.");
		}
		for (const [key, value] of Object.entries(options.query ?? {})) {
			if (value !== undefined) url.searchParams.set(key, String(value));
		}

		const headers = new Headers(options.headers);
		headers.set("accept", "application/json");
		// This advisory header historically identifies the installed React SDK.
		if (reactVersion) headers.set("x-allauth-sdk-version", reactVersion);
		else headers.delete("x-allauth-sdk-version");
		if (options.body !== undefined)
			headers.set("content-type", "application/json");
		const method =
			options.method ?? (options.body === undefined ? "GET" : "POST");
		let response: Response;
		let value: unknown;
		try {
			response = await fetch(url.href, {
				method,
				headers,
				body:
					options.body === undefined ? undefined : JSON.stringify(options.body),
				credentials: "same-origin",
				cache: "no-store",
				redirect: "error",
				signal: options.signal,
			});
			const body = await response.text();
			if (body) {
				try {
					value = JSON.parse(body) as unknown;
				} catch {
					value = undefined;
				}
			}
		} catch {
			return requestFailure(options.signal?.aborted === true);
		}
		if (options.signal?.aborted) return requestFailure(true);
		const fields = record(value);
		if (!response.ok) {
			const details = record(fields?.error);
			const code = fields?.code ?? details?.code;
			return {
				data: null,
				error: {
					status: response.status,
					statusText: response.statusText,
					code: typeof code === "string" ? code : undefined,
					message: authError(value),
					retryAfter: response.headers.get("retry-after") ?? undefined,
				},
			};
		}
		if (
			(value === undefined && response.status !== 204) ||
			(endpoint.startsWith("session-tasks/") &&
				!validTaskResult(endpoint, fields))
		) {
			return {
				data: null,
				error: {
					code: "INVALID_RESPONSE",
					status: response.status,
					statusText: response.statusText,
					message: "AllAuth returned an unreadable response.",
				},
			};
		}
		if (fields?.sessionTaskRedirect === true) {
			if (!endpoint.startsWith("session-tasks/")) {
				// The server expired the previous browser session when it issued the pending proof.
				invalidateIdentity(true);
				broadcastSessionChange();
				onSessionTaskRedirect?.(
					fields.task === "verify-sms" ||
						fields.task === "select-organization" ||
						fields.task === "enroll-mfa"
						? fields.task
						: undefined,
				);
			}
		} else if (fields?.twoFactorRedirect === true) {
			const methods = fields.twoFactorMethods;
			onTwoFactorRedirect(
				Array.isArray(methods)
					? methods.filter(
							(method): method is string => typeof method === "string",
						)
					: undefined,
			);
		} else if (fields?.redirect === true) {
			navigate(fields.url, origin);
		}
		invalidateAfterSuccess(endpoint, method, fields);
		return { data: (value ?? null) as T | null, error: null };
	}

	const get =
		<T, Q extends ClientQuery = ClientQuery>(endpoint: string) =>
		(
			options?: ClientQueryOptions<Q> & WithFetchOptions,
			fetchOptions?: ClientFetchOptions,
		) =>
			request<T>(endpoint, {
				...fetchOptions,
				...options,
				...options?.fetchOptions,
				method: "GET",
			});
	const postOptional =
		<T, B extends object>(endpoint: string) =>
		(input?: B & WithFetchOptions, options?: ClientFetchOptions) => {
			const { fetchOptions, ...body } = input ?? {};
			return request<T>(endpoint, {
				...options,
				...fetchOptions,
				method: "POST",
				body,
			});
		};
	const post = <T, B extends object>(endpoint: string) =>
		postOptional<T, B>(endpoint) as (
			input: B & WithFetchOptions,
			options?: ClientFetchOptions,
		) => Promise<ClientResult<T>>;

	const getSession = async (
		input?: ClientQueryOptions<SessionQuery> & WithFetchOptions,
		fetchOptions?: ClientFetchOptions,
	): Promise<ClientResult<AllAuthSession>> => {
		type SessionResponse = AllAuthSession & { needsRefresh?: boolean };
		const options = { ...fetchOptions, ...input, ...input?.fetchOptions };
		let result = await request<SessionResponse>("get-session", options);
		if (
			result.data?.needsRefresh &&
			!options?.query?.disableRefresh &&
			!options?.signal?.aborted
		) {
			const refreshed = await request<SessionResponse>("get-session", {
				...options,
				method: "POST",
			});
			if (refreshed.error?.code !== "NETWORK_ERROR") result = refreshed;
		}
		if (!result.data) return result;
		if (result.data.session === null && result.data.user === null)
			return { data: null, error: null };
		if (
			typeof result.data.session?.id !== "string" ||
			typeof result.data.user?.id !== "string"
		) {
			return {
				data: null,
				error: {
					code: "INVALID_RESPONSE",
					status: 200,
					statusText: "OK",
					message: "AllAuth returned an unreadable session.",
				},
			};
		}
		return result;
	};

	const enroll = "organization/enrollment";
	const keys = "organization/access-keys";
	type Tenant = { organizationId: string };
	type Credential = Tenant & {
		id: string;
		name: string;
		audience: string;
		scopes: string[];
		expiresAt: string;
	};
	type GeneratedKey = { credential: Credential; key: string };
	const organization = {
		/** Discover offers for a verified domain and manage membership requests. */
		enrollment: {
			discover: () =>
				post<
					{
						offers: (Tenant & {
							name: string;
							mode: "invitation" | "suggestion";
							pending: boolean;
						})[];
					},
					{ action: "discover" }
				>(enroll)({ action: "discover" }),
			profile: (organizationId: string) =>
				post<
					{
						publicMetadata: Record<string, unknown>;
						roleSet: string | null;
						applicationRole: string | null;
					},
					Tenant & { action: "profile" }
				>(enroll)({ action: "profile", organizationId }),
			accept: (organizationId: string) =>
				post<
					{ member: AllAuthOrganizationMember },
					Tenant & { action: "accept" }
				>(enroll)({ action: "accept", organizationId }),
			request: (organizationId: string) =>
				post<{ pending: true }, Tenant & { action: "request" }>(enroll)({
					action: "request",
					organizationId,
				}),
			withdraw: (organizationId: string) =>
				post<{ success: true }, Tenant & { action: "withdraw" }>(enroll)({
					action: "withdraw",
					organizationId,
				}),
			queue: (organizationId: string, offset = 0) =>
				post<
					{
						requests: { id: string; email: string; createdAt: string }[];
						more: boolean;
					},
					Tenant & { action: "queue"; offset: number }
				>(enroll)({ action: "queue", organizationId, offset }),
			review: (
				organizationId: string,
				requestId: string,
				decision: "approve" | "reject",
			) =>
				post<
					{ member: AllAuthOrganizationMember } | { success: true },
					Tenant & {
						action: "review";
						requestId: string;
						decision: "approve" | "reject";
					}
				>(enroll)({ action: "review", organizationId, requestId, decision }),
		},
		/** Manage organization credentials as the current user. Create and rotate return the secret once. */
		accessKeys: {
			list: (organizationId: string) =>
				post<{ keys: Credential[] }, Tenant & { action: "list" }>(keys)({
					action: "list",
					organizationId,
				}),
			create: (
				input: Tenant & {
					name: string;
					audience: string;
					scopes: string[];
					expiresInDays?: number;
				},
			) =>
				post<GeneratedKey, typeof input & { action: "create" }>(keys)({
					...input,
					action: "create",
				}),
			rotate: (input: Tenant & { id: string; expiresInDays?: number }) =>
				post<GeneratedKey, typeof input & { action: "rotate" }>(keys)({
					...input,
					action: "rotate",
				}),
			revoke: (organizationId: string, id: string) =>
				post<{ revoked: true }, Tenant & { action: "revoke"; id: string }>(
					keys,
				)({ organizationId, id, action: "revoke" }),
		},
		list: get<AllAuthOrganization[]>("organization/list"),
		getFullOrganization: get<
			FullOrganization,
			OrgScope & { organizationSlug?: string; membersLimit?: number }
		>("organization/get-full-organization"),
		getActiveMember: get<AllAuthOrganizationMember>(
			"organization/get-active-member",
		),
		getActiveMemberRole: get<
			ActiveMemberRole,
			OrgScope & { organizationSlug?: string; userId?: string }
		>("organization/get-active-member-role"),
		getInvitation: get<
			AllAuthInvitation & {
				organizationName: string;
				organizationSlug: string;
				inviterEmail: string;
			},
			{ id: string }
		>("organization/get-invitation"),
		listInvitations: get<AllAuthInvitation[], OrgScope>(
			"organization/list-invitations",
		),
		listUserInvitations: get<UserInvitation[]>(
			"organization/list-user-invitations",
		),
		listMembers: get<
			{ members: MemberWithUser[]; total: number },
			OrgScope & {
				organizationSlug?: string;
				limit?: number | string;
				offset?: number | string;
				sortBy?: string;
				sortDirection?: "asc" | "desc";
				filterField?: string;
				filterOperator?: string;
				filterValue?: string | number | boolean;
			}
		>("organization/list-members"),
		listRoles: get<AllAuthOrganizationRole[], OrgScope>(
			"organization/list-roles",
		),
		getRole: get<AllAuthOrganizationRole, OrgScope & RoleSelector>(
			"organization/get-role",
		),
		listTeams: get<AllAuthTeam[], OrgScope>("organization/list-teams"),
		listUserTeams: get<AllAuthTeam[]>("organization/list-user-teams"),
		listTeamMembers: get<AllAuthTeamMember[], { teamId?: string }>(
			"organization/list-team-members",
		),
		checkSlug: post<{ status: boolean }, { slug: string }>(
			"organization/check-slug",
		),
		hasPermission: post<
			{ success: boolean; error?: string | null },
			OrgScope & { permissions: AllAuthPermissions }
		>("organization/has-permission"),
		/** Join an open managed organization as the signed-in, verified user. */
		joinManaged: post<
			{ member: AllAuthOrganizationMember },
			{ organizationId: string }
		>("organization/join-managed"),
		create: post<
			AllAuthOrganization & { members: AllAuthOrganizationMember[] },
			{
				name: string;
				slug: string;
				logo?: string;
				metadata?: Record<string, unknown>;
				keepCurrentActiveOrganization?: boolean;
			}
		>("organization/create"),
		update: post<
			AllAuthOrganization,
			OrgScope & {
				data: Partial<
					Pick<AllAuthOrganization, "name" | "slug" | "logo" | "metadata">
				>;
			}
		>("organization/update"),
		delete: post<AllAuthOrganization, { organizationId: string }>(
			"organization/delete",
		),
		setActive: postOptional<
			AllAuthOrganization,
			{ organizationId?: string | null; organizationSlug?: string }
		>("organization/set-active"),
		inviteMember: post<
			AllAuthInvitation,
			OrgScope & {
				email: string;
				role: string | string[];
				resend?: boolean;
				teamId?: string | string[];
			}
		>("organization/invite-member"),
		acceptInvitation: post<InvitationResult, { invitationId: string }>(
			"organization/accept-invitation",
		),
		rejectInvitation: post<
			{ invitation: AllAuthInvitation; member: null },
			{ invitationId: string }
		>("organization/reject-invitation"),
		cancelInvitation: post<AllAuthInvitation, { invitationId: string }>(
			"organization/cancel-invitation",
		),
		updateMemberRole: post<
			AllAuthOrganizationMember,
			OrgScope & { memberId: string; role: string | string[] }
		>("organization/update-member-role"),
		removeMember: post<
			{ member: AllAuthOrganizationMember },
			OrgScope & { memberIdOrEmail: string }
		>("organization/remove-member"),
		leave: post<AllAuthOrganizationMember, { organizationId: string }>(
			"organization/leave",
		),
		createTeam: post<AllAuthTeam, OrgScope & { name: string }>(
			"organization/create-team",
		),
		updateTeam: post<
			AllAuthTeam,
			TeamScope & { data: { name?: string; organizationId?: string } }
		>("organization/update-team"),
		removeTeam: post<{ message: string }, TeamScope>(
			"organization/remove-team",
		),
		setActiveTeam: postOptional<AllAuthTeam, { teamId?: string | null }>(
			"organization/set-active-team",
		),
		addTeamMember: post<AllAuthTeamMember, TeamMemberInput>(
			"organization/add-team-member",
		),
		removeTeamMember: post<{ message: string }, TeamMemberInput>(
			"organization/remove-team-member",
		),
		createRole: post<
			{
				success: boolean;
				roleData: AllAuthOrganizationRole;
				statements: AllAuthPermissions;
			},
			OrgScope & { role: string; permission: AllAuthPermissions }
		>("organization/create-role"),
		updateRole: post<
			{ success: boolean; roleData: AllAuthOrganizationRole },
			OrgScope &
				RoleSelector & {
					data: { roleName?: string; permission?: AllAuthPermissions };
				}
		>("organization/update-role"),
		deleteRole: post<{ success: boolean }, OrgScope & RoleSelector>(
			"organization/delete-role",
		),
	};

	const organizations = createClientQuery(organization.list);
	const activeOrganization = createClientQuery(
		organization.getFullOrganization,
	);
	const activeMember = createClientQuery(organization.getActiveMember);
	const activeMemberRole = createClientQuery(organization.getActiveMemberRole);
	const listPasskeys = get<AllAuthPasskey[]>("passkey/list-user-passkeys");
	const passkeys = createClientQuery(listPasskeys);
	const session = createClientQuery(
		getSession,
		(previous, current) => {
			if (previous && previous.user.id !== current?.user.id) {
				invalidateIdentity(false);
			}
		},
		(refresh) =>
			listenForSessionUpdates(path, refresh, () => invalidateIdentity(true)),
	);

	let organizationRevision = 0;
	const observers = new Set<() => void>();
	function observeOrganization(listener: () => void) {
		observers.add(listener);
		return () => {
			observers.delete(listener);
		};
	}
	function invalidateActiveOrganization(clear = false) {
		organizationRevision++;
		for (const listener of observers) listener();
		activeOrganization.invalidate(clear);
		activeMember.invalidate(clear);
		activeMemberRole.invalidate(clear);
	}

	function invalidateIdentity(includeSession: boolean) {
		if (includeSession) session.invalidate(true);
		organizations.invalidate(true);
		invalidateActiveOrganization(true);
		passkeys.invalidate(true);
	}

	function broadcastSessionChange() {
		if (typeof window === "undefined") return;
		try {
			window.localStorage.setItem(
				`allauth:session:${path}`,
				String(Date.now()),
			);
		} catch {
			// A blocked storage API does not prevent authentication.
		}
	}

	function invalidateAfterSuccess(
		endpoint: string,
		method: string,
		data: Record<string, unknown> | null,
	) {
		if (data?.twoFactorRedirect === true || data?.sessionTaskRedirect === true)
			return;
		if (
			endpoint.startsWith("session-tasks/") &&
			(!record(data?.session)?.id || !record(data?.user)?.id)
		)
			return;
		if (
			endpoint === "organization/access-keys" ||
			(endpoint === "organization/enrollment" && !data?.member)
		)
			return;
		if (identityActions.has(endpoint)) {
			invalidateIdentity(true);
			broadcastSessionChange();
			return;
		}
		if (
			sessionActions.has(endpoint) ||
			endpoint.startsWith("two-factor/") ||
			(endpoint === "passkey/verify-registration" && data?.session)
		) {
			session.invalidate();
			broadcastSessionChange();
		}
		if (
			method === "POST" &&
			endpoint.startsWith("organization/") &&
			endpoint !== "organization/has-permission" &&
			endpoint !== "organization/check-slug"
		) {
			invalidateActiveOrganization(sessionActions.has(endpoint));
		}
		if (organizationListActions.has(endpoint)) organizations.invalidate();
		if (passkeyListActions.has(endpoint)) passkeys.invalidate();
	}

	const ceremonies = createPasskeyActions<
		Authentication & Partial<AllAuthSession>
	>(request);
	return {
		getSession,
		/** Resume pending sign-in. Only a final session and user complete the flow. */
		sessionTasks: {
			status: postOptional<AllAuthSessionTask, { offset?: number }>(
				"session-tasks/status",
			),
			/** Prove possession of the already enrolled phone. More steps can follow. */
			verifySms: post<
				AllAuthSessionTask | AllAuthSession,
				{ id: string; code: string }
			>("session-tasks/verify-sms"),
			selectOrganization: post<
				AllAuthSessionTask | AllAuthSession,
				{ organizationId: string }
			>("session-tasks/select-organization"),
			startMfa: postOptional<AllAuthTaskEnrollment, { password?: string }>(
				"session-tasks/start-mfa",
			),
			verifyMfa: post<AllAuthSession, { code: string }>(
				"session-tasks/verify-mfa",
			),
			cancel: postOptional<{ cancelled: true }, Record<never, never>>(
				"session-tasks/cancel",
			),
		},
		/** Manage verified secondary addresses. Successful verification can change the primary address. */
		profileEmails: {
			list: get<AllAuthProfileEmails>("profile/emails"),
			request: post<{ requestId: string }, AllAuthProfileEmailRequest>(
				"profile/emails/request",
			),
			verify: post<
				AllAuthProfileEmails,
				{ requestId: string; code: string; primaryCode?: string }
			>("profile/emails/verify"),
		},
		/** Use the current browser session to manage remembered devices or verify credentials again. */
		sessionSecurity: {
			devices: postOptional<AllAuthDeviceSecurity, { offset?: number }>(
				"session/devices",
			),
			forgetDevice: post<
				{ forgotten: number },
				Pick<AllAuthTrustedDevice, "id" | "kind"> | { all: true }
			>("session/forget-device"),
			reverify: post<
				{ verified: true; expiresAt: string },
				{ password: string; code?: string }
			>("session/reverify"),
		},
		/** Issue a short-lived token for a configured application audience. Keep the result in memory. */
		issueTemplateToken: post<
			{ jwt: string; expiresAt: string },
			{ template: string }
		>("jwt-templates/issue"),
		/** Present the exact requested capabilities for an explicit owner decision. */
		agentTasks: {
			list: get<{
				tasks: AllAuthAgentTask[];
				analytics: Record<
					| "executions"
					| "pending"
					| "completed"
					| "denied"
					| "revoked"
					| "expired",
					number
				>;
			}>("agent/tasks"),
			decide: post<
				{ status: "approved" | "denied" },
				{
					task_id: string;
					capabilities: readonly AllAuthTaskScope[];
					action: "approve" | "deny";
				}
			>("agent/tasks/decide"),
			revoke: post<{ status: "revoked" }, { task_id: string }>(
				"agent/tasks/revoke",
			),
		},
		/** Switch between verified browser accounts without reading their credentials. */
		deviceAccounts: {
			list: get<AllAuthDeviceAccount[]>("sdk/device-accounts"),
			switch: post<{ success: true }, { handle: string }>(
				"sdk/device-accounts/switch",
			),
			remove: post<{ success: true }, { handle: string }>(
				"sdk/device-accounts/remove",
			),
		},
		/** Submit a waitlist request or record explicit acceptance of the displayed terms. */
		registration: {
			request: post<{ received: true }, { email: string }>(
				"registration/request",
			),
			accept: post<
				{ accepted: true },
				{ accepted: true; url: string; version: string }
			>("registration/accept"),
		},
		/** Observe the session while this page is active. Returns a cleanup function. */
		subscribeSession(listener: (state: AllAuthSessionState) => void) {
			const previous = session.read();
			const unsubscribe = session.subscribe(() => listener(session.read()));
			if (previous === session.read()) listener(previous);
			return unsubscribe;
		},
		useSession: () =>
			useStore(session.subscribe, session.read, session.readServer),
		useListOrganizations: () =>
			useStore(
				organizations.subscribe,
				organizations.read,
				organizations.readServer,
			),
		useActiveOrganization: () =>
			useStore(
				activeOrganization.subscribe,
				activeOrganization.read,
				activeOrganization.readServer,
			),
		useActiveMember: () =>
			useStore(
				activeMember.subscribe,
				activeMember.read,
				activeMember.readServer,
			),
		useActiveMemberRole: () =>
			useStore(
				activeMemberRole.subscribe,
				activeMemberRole.read,
				activeMemberRole.readServer,
			),
		/** Recheck permission displays after local organization or role changes. */
		useOrganizationRevision: () =>
			useStore(
				observeOrganization,
				() => organizationRevision,
				() => 0,
			),
		useListPasskeys: () =>
			useStore(passkeys.subscribe, passkeys.read, passkeys.readServer),
		phone: {
			status: postOptional<
				{
					sms: boolean;
					phoneSignUp?: true;
					smsSecondFactor?: true;
					suffix: string | null;
					challenge: boolean;
					siteKey: string | null;
				},
				Record<never, never>
			>("phone-number/status"),
			sendCode: post<
				{ id: string },
				{
					phone: string;
					purpose: "sign-in" | "enroll" | "sign-up" | "second-factor";
				}
			>("phone-number/send-otp"),
			/** Confirm the phone before requesting the sign-up email code. */
			confirmSignUp: post<{ verified: true }, { id: string; code: string }>(
				"phone-number/confirm-sign-up",
			),
			verify: post<Status, { id: string; code: string }>("phone-number/verify"),
			remove: postOptional<Status, Record<never, never>>("phone-number/remove"),
		},
		signIn: {
			phone: post<Authentication, { id: string; code: string }>(
				"sign-in/phone-number",
			),
			email: post<
				Authentication,
				{
					email: string;
					password: string;
					callbackURL?: string;
					rememberMe?: boolean;
				}
			>("sign-in/email"),
			username: post<
				Authentication,
				{
					username: string;
					password: string;
					callbackURL?: string;
					rememberMe?: boolean;
				}
			>("sign-in/username"),
			anonymous: postOptional<Authentication, Record<never, never>>(
				"sign-in/anonymous",
			),
			emailOtp: post<
				Authentication,
				{ email: string; otp: string; name?: string; image?: string }
			>("sign-in/email-otp"),
			magicLink: post<
				Status,
				{
					email: string;
					name?: string;
					callbackURL?: string;
					newUserCallbackURL?: string;
					errorCallbackURL?: string;
				}
			>("sign-in/magic-link"),
			/** Begin enterprise OIDC using the primary application's signed callback. */
			sso: (
				input: {
					email: string;
					callbackURL: string;
					newUserCallbackURL?: string;
					errorCallbackURL?: string;
					requestSignUp?: boolean;
				} & WithFetchOptions,
				options?: ClientFetchOptions,
			) => {
				const { fetchOptions, ...body } = input;
				return request<Redirect>("sign-in/sso", {
					...options,
					...fetchOptions,
					method: "POST",
					body: { ...body, providerType: "oidc", sdkProxy: true },
				});
			},
			social: post<Authentication, SocialInput>("sign-in/social"),
			passkey: ceremonies.signInPasskey,
		},
		signUp: {
			/** Complete registration with the verified phone intent and the separate email code. */
			phone: post<
				Authentication & Partial<AllAuthSession>,
				{ id: string; email: string; name: string; otp: string }
			>("sign-up/phone-number"),
			email: post<{ user: AllAuthUser } & Pending, SignupInput>(
				"sign-up/email",
			),
		},
		signOut: postOptional<{ success: boolean }, Record<never, never>>(
			"sign-out",
		),
		requestPasswordReset: post<
			Status & { message?: string },
			{ email: string; redirectTo?: string }
		>("request-password-reset"),
		resetPassword: post<Status, { newPassword: string; token?: string }>(
			"reset-password",
		),
		updateUser: post<
			Status,
			{
				name?: string;
				image?: string | null;
				username?: string;
				displayUsername?: string;
			}
		>("update-user"),
		changePassword: post<
			{ user: AllAuthUser },
			{
				newPassword: string;
				currentPassword: string;
				revokeOtherSessions?: boolean;
			}
		>("change-password"),
		setPassword: post<Status, { newPassword: string }>("set-password"),
		changeEmail: post<Status, { newEmail: string; callbackURL?: string }>(
			"change-email",
		),
		deleteUser: post<
			Status & { message?: string },
			{ callbackURL?: string; password?: string; token?: string }
		>("delete-user"),
		listAccounts:
			get<
				{
					id: string;
					providerId: string;
					accountId: string;
					scopes?: string[];
				}[]
			>("list-accounts"),
		linkSocial: post<Authentication, SocialInput>("link-social"),
		unlinkAccount: post<Status, { providerId: string; accountId?: string }>(
			"unlink-account",
		),
		isUsernameAvailable: post<{ available: boolean }, { username: string }>(
			"is-username-available",
		),
		deleteAnonymousUser: postOptional<Status, Record<never, never>>(
			"delete-anonymous-user",
		),
		sendVerificationEmail: post<
			Status,
			{ email: string; callbackURL?: string }
		>("send-verification-email"),
		verifyEmail: get<
			Redirect & Pending & { user: AllAuthUser | null; status: boolean },
			{ token: string; callbackURL?: string }
		>("verify-email"),
		emailOtp: {
			sendVerificationOtp: post<
				{ success: boolean },
				{ email: string; type: OtpPurpose }
			>("email-otp/send-verification-otp"),
			checkVerificationOtp: post<
				{ success: boolean },
				{ email: string; otp: string; type: OtpPurpose }
			>("email-otp/check-verification-otp"),
			verifyEmail: post<Authentication, { email: string; otp: string }>(
				"email-otp/verify-email",
			),
			requestPasswordReset: post<{ success: boolean }, { email: string }>(
				"email-otp/request-password-reset",
			),
			resetPassword: post<
				{ success: boolean },
				{ email: string; otp: string; password: string }
			>("email-otp/reset-password"),
			requestEmailChange: post<
				{ success: boolean },
				{ newEmail: string; otp?: string }
			>("email-otp/request-email-change"),
			changeEmail: post<
				{ success: boolean },
				{ newEmail: string; otp: string }
			>("email-otp/change-email"),
		},
		organization: {
			...organization,
			/** Bind reads to one tab's organisation without changing the session's active organisation. */
			forTab(organizationId: string) {
				if (
					typeof organizationId !== "string" ||
					!organizationId.trim() ||
					organizationId.trim() !== organizationId
				)
					throw new TypeError("Provide an explicit organization ID.");
				const query = { organizationId };
				return Object.freeze({
					organizationId,
					getMemberRole: () => organization.getActiveMemberRole({ query }),
					hasPermission: (permissions: AllAuthPermissions) =>
						organization.hasPermission({ organizationId, permissions }),
					profile: () => organization.enrollment.profile(organizationId),
					listMembers: ({
						limit,
						offset,
					}: {
						limit?: number;
						offset?: number;
					} = {}) =>
						organization.listMembers({
							query: { organizationId, limit, offset },
						}),
					listTeams: () => organization.listTeams({ query }),
					listRoles: () => organization.listRoles({ query }),
					listInvitations: () => organization.listInvitations({ query }),
				});
			},
		},
		twoFactor: {
			enable: post<
				{ method: string; totpURI: string; backupCodes: string[] },
				{ password?: string; issuer?: string }
			>("two-factor/enable"),
			disable: post<Status, { password?: string }>("two-factor/disable"),
			verifyTotp: post<Authentication, FactorInput>("two-factor/verify-totp"),
			verifyBackupCode: post<
				Authentication,
				FactorInput & { disableSession?: boolean }
			>("two-factor/verify-backup-code"),
			generateBackupCodes: post<
				Status & { backupCodes: string[] },
				{ password?: string }
			>("two-factor/generate-backup-codes"),
			getTotpUri: post<{ totpURI: string }, { password?: string }>(
				"two-factor/get-totp-uri",
			),
		},
		passkey: {
			addPasskey: ceremonies.addPasskey,
			deletePasskey: post<Status, { id: string }>("passkey/delete-passkey"),
			updatePasskey: post<
				{ passkey: AllAuthPasskey },
				{ id: string; name: string }
			>("passkey/update-passkey"),
			listUserPasskeys: listPasskeys,
		},
	};
}

/** First-party browser operations exposed through useAllAuth().client. */
export type AllAuthClient = ReturnType<typeof createBrowserClient>;
