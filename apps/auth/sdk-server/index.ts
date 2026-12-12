// cspell:words aamk aamt aaok aatu
import { proxyBasePath } from "../sdk/helpers";
import type { AllAuthProxyOptions as ProxyOptions } from "../sdk/next";
import { createAllAuthProxy as createProxy } from "../sdk/next";
import { responseCookies, signProxyRequest } from "../sdk/proxy-transport";

export type {
	AllAuthBrokerTwoFactorOptions,
	AllAuthSatelliteOptions,
	AllAuthSupportAccessOptions,
} from "../sdk/next";

/** Shared application proxy options plus the local route mounted by your server. */
export interface AllAuthProxyOptions extends ProxyOptions {
	/** Same-origin route prefix. Defaults to /api/allauth. */
	basePath?: string;
}

/** Mount this Fetch handler on the application's auth route. No framework routing context is required. */
export function createAllAuthProxy({
	basePath,
	...options
}: AllAuthProxyOptions) {
	const app = origin(options.appOrigin);
	const prefix = proxyBasePath(basePath);
	if (options.satellite && prefix !== "/api/allauth")
		throw new TypeError(
			"Satellite sessions require the default /api/allauth callback.",
		);
	if (options.supportAccess) {
		if (
			options.supportAccess.basePath !== undefined &&
			options.supportAccess.basePath !== prefix
		) {
			throw new TypeError(
				"The support callback and proxy must share a base path.",
			);
		}
		options.supportAccess = { ...options.supportAccess, basePath: prefix };
	}
	if (options.brokerTwoFactor && prefix !== "/api/allauth") {
		throw new TypeError(
			"In-app broker MFA requires the default /api/allauth callback.",
		);
	}
	const proxy = createProxy(options);
	return async (request: Request): Promise<Response> => {
		const url = new URL(request.url);
		if (url.origin !== app.origin || !url.pathname.startsWith(prefix + "/")) {
			return new Response(null, {
				status: 404,
				headers: { "cache-control": "no-store" },
			});
		}
		const all = url.pathname.slice(prefix.length + 1).split("/");
		return proxy(request, { params: Promise.resolve({ all }) });
	};
}

/** Configure one project environment. Omit credentials the server does not need. */
export interface AllAuthServerOptions {
	project: string;
	/** Exact service origin, defaulting to the hosted AllAuth service. */
	allauthURL?: string;
	/** The registered application origin and proxy secret enable session and permission checks. */
	appOrigin?: string;
	proxySecret?: string;
	/** A directory:read credential for this project. */
	directoryKey?: string;
	/** A separate organizations:manage credential for this project. */
	organizationsKey?: string;
	/** Credential of a single machine in this environment. Never expose it in a browser. */
	machineKey?: string;
	/** Separate tenant billing usage key. This can act on all billing subjects in the project. */
	billingKey?: string;
	/** Optional trusted Fetch implementation, e.g. a worker service binding. */
	fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

/** Structured failure. The code and optional Retry-After never contain the service response body. */
export interface AllAuthServerError extends Error {
	name: "AllAuthServerError";
	status: number;
	code: string;
	retryAfter?: string;
}

/** Narrow SDK failures without parsing error messages. */
export function isAllAuthServerError(
	value: unknown,
): value is AllAuthServerError {
	return (
		value instanceof Error &&
		value.name === "AllAuthServerError" &&
		"status" in value &&
		typeof value.status === "number" &&
		"code" in value &&
		typeof value.code === "string"
	);
}

function failure(
	status: number,
	code: string,
	retryAfter?: string | null,
): AllAuthServerError {
	return Object.assign(
		new Error(`AllAuth request failed (${status}, ${code}).`),
		{
			name: "AllAuthServerError" as const,
			status,
			code,
			...(retryAfter ? { retryAfter } : {}),
		},
	);
}

function invalidResponse(): never {
	throw failure(502, "INVALID_ALLAUTH_RESPONSE");
}

function object(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function string(value: unknown): value is string {
	return typeof value === "string" && value.length > 0;
}

function nullableString(value: unknown): value is string | null {
	return value === null || typeof value === "string";
}

function optionalString(value: unknown): string | null {
	if (value == null) return null;
	return string(value) ? value : invalidResponse();
}

/** A live project identity. This projection excludes session tokens and private metadata. */
export interface AllAuthServerSession {
	session: {
		id: string;
		userId: string;
		expiresAt: string;
		createdAt: string;
		activeOrganizationId: string | null;
		activeTeamId: string | null;
		impersonatedBy: string | null;
	};
	user: {
		id: string;
		name: string;
		email: string;
		emailVerified: boolean;
		isAnonymous: boolean;
		twoFactorEnabled: boolean;
		publicMetadata: unknown;
	};
}

function parseSession(body: unknown): AllAuthServerSession | null {
	if (body === null) return null;
	if (!object(body) || !object(body.user) || !object(body.session))
		invalidResponse();
	const { user, session } = body;
	if (
		!string(session.id) ||
		!string(user.id) ||
		session.userId !== user.id ||
		!string(session.expiresAt) ||
		!Number.isFinite(Date.parse(session.expiresAt)) ||
		!string(session.createdAt) ||
		!Number.isFinite(Date.parse(session.createdAt)) ||
		typeof user.name !== "string" ||
		typeof user.email !== "string" ||
		typeof user.emailVerified !== "boolean" ||
		(user.isAnonymous != null && typeof user.isAnonymous !== "boolean")
	)
		invalidResponse();
	if (Date.parse(session.expiresAt) <= Date.now()) return null;
	if (
		user.banned ||
		user.directoryDisabled ||
		(session.status != null && session.status !== "active")
	) {
		throw failure(403, "SESSION_RESTRICTED");
	}
	return {
		session: {
			id: session.id,
			userId: user.id,
			expiresAt: session.expiresAt,
			createdAt: session.createdAt,
			activeOrganizationId: optionalString(session.activeOrganizationId),
			activeTeamId: optionalString(session.activeTeamId),
			impersonatedBy: optionalString(session.impersonatedBy),
		},
		user: {
			id: user.id,
			name: user.name,
			email: user.email,
			emailVerified: user.emailVerified,
			isAnonymous: user.isAnonymous === true,
			twoFactorEnabled: user.twoFactorEnabled === true,
			publicMetadata: user.publicMetadata,
		},
	};
}

/** Optional outgoing response headers allow refresh and clear-cookie handling. */
export interface SessionOptions {
	responseHeaders?: Headers;
}

/** Guards exclude anonymous and impersonated identities unless explicitly admitted. */
export interface SessionGuardOptions extends SessionOptions {
	allowAnonymous?: boolean;
	allowImpersonation?: boolean;
	requireVerifiedEmail?: boolean;
}

/** Explicit organization context prevents implicit fallback to another tab's selection. */
export interface OrganizationPermission {
	organizationId: string;
	permissions: Record<string, readonly string[]>;
}

/** Directory request page. Each page represents one live read. */
export interface PageOptions {
	limit?: number;
	offset?: number;
}

interface Pagination {
	total: number;
	limit: number;
	offset: number;
}

/** Project and page identity returned with every directory result. */
export interface DirectoryPage extends Pagination {
	project: string;
	projectId: string;
	environment: "development" | "production";
}

/** Safe directory user fields, including live restriction flags. */
export interface DirectoryUser {
	id: string;
	name: string;
	email: string;
	emailVerified: boolean;
	twoFactorEnabled: boolean | null;
	image: string | null;
	banned: boolean | null;
	banExpires: string | null;
	directoryDisabled: boolean | null;
	createdAt: string;
	updatedAt: string;
}

/** Safe directory organization. */
export interface DirectoryOrganization {
	id: string;
	name: string;
	slug: string;
	logo: string | null;
	createdAt: string;
}

/** A membership relates a user ID and an organization ID by a separate member ID. */
export interface OrganizationMember {
	id: string;
	userId: string;
	organizationId: string;
	role: string;
	createdAt: string;
}

/** Built-in or custom role definition. Use hasPermission for live authorization. */
export interface DirectoryRole {
	id: string;
	role: string;
	permission: Record<string, string[]>;
	builtIn: boolean;
}

/** Scope a member list to a user, an organization, or both. */
export type MemberQuery = PageOptions &
	(
		| { organizationId: string; userId?: string }
		| { organizationId?: string; userId: string }
	);

/** A project-bound, application-managed organization. */
export interface ManagedOrganization {
	id: string;
	name: string;
	slug: string;
	logo: string | null;
	externalId: string;
	joinPolicy: "restricted" | "open";
}

/** Pending, accepted or revoked invitation record. */
export interface ManagedInvitation {
	id: string;
	organizationId: string;
	email: string;
	role: string | null;
	status: string;
	expiresAt: string;
}

/** Resolve this actor from a trusted server session, never a form submission. */
export interface ManagedActor {
	organizationId: string;
	actorId: string;
}

/** Only pass this separately after authorizing the actor as an application operator. */
export interface OperatorOverride {
	operator: true;
}

type ManagedMember = ManagedActor & { memberId: string };
type ManagedRole = "member" | "admin";
type DirectoryRows = {
	users: DirectoryUser;
	organizations: DirectoryOrganization;
	members: OrganizationMember;
	roles: DirectoryRole;
};

function page({ limit = 25, offset = 0 }: PageOptions) {
	if (
		!Number.isInteger(limit) ||
		limit < 1 ||
		limit > 100 ||
		!Number.isInteger(offset) ||
		offset < 0 ||
		offset > 100_000
	) {
		throw new RangeError(
			"Use a limit of 1 to 100 and an offset of 0 to 100000.",
		);
	}
	return { limit, offset };
}

function checkPage(
	body: Record<string, unknown>,
	rows: unknown,
	expected: PageOptions,
): unknown[] {
	const { limit, offset } = page(expected);
	if (
		!Array.isArray(rows) ||
		!Number.isSafeInteger(body.total) ||
		typeof body.total !== "number" ||
		body.total < 0 ||
		body.limit !== limit ||
		body.offset !== offset ||
		rows.length !== Math.min(limit, Math.max(0, body.total - offset))
	)
		invalidResponse();
	return rows;
}

function isMember(row: Record<string, unknown>) {
	return (
		string(row.id) &&
		string(row.userId) &&
		string(row.organizationId) &&
		string(row.role) &&
		string(row.createdAt)
	);
}

function matchesDirectoryRow(
	collection: keyof DirectoryRows,
	row: unknown,
): row is Record<string, unknown> {
	if (!object(row) || !string(row.id)) return false;
	switch (collection) {
		case "users":
			return (
				string(row.email) &&
				typeof row.emailVerified === "boolean" &&
				nullableString(row.image) &&
				nullableString(row.banExpires) &&
				typeof row.name === "string" &&
				string(row.createdAt) &&
				string(row.updatedAt) &&
				[row.banned, row.directoryDisabled, row.twoFactorEnabled].every(
					(flag) => flag === null || typeof flag === "boolean",
				)
			);
		case "organizations":
			return (
				string(row.name) &&
				string(row.slug) &&
				string(row.createdAt) &&
				nullableString(row.logo)
			);
		case "members":
			return isMember(row);
		case "roles":
			return (
				string(row.role) &&
				typeof row.builtIn === "boolean" &&
				object(row.permission) &&
				Object.values(row.permission).every(
					(actions) => Array.isArray(actions) && actions.every(string),
				)
			);
	}
}

function origin(input: string) {
	const url = new URL(input);
	const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
	if (
		url.hostname.includes("*") ||
		(input !== url.origin && input !== url.origin + "/") ||
		(url.protocol !== "https:" && !(url.protocol === "http:" && local))
	) {
		throw new TypeError(
			"Use an exact HTTPS origin or HTTP loopback for development.",
		);
	}
	return url;
}

const encoder = new TextEncoder();
const algorithm = { name: "HMAC", hash: "SHA-256" };

function projectCookies(headers: Headers, prefix: string, secure: boolean) {
	return (headers.get("cookie") ?? "")
		.split(";")
		.map((pair) => pair.trim())
		.filter(
			(pair) =>
				pair.includes("=") && pair.replace(/^__Secure-/, "").startsWith(prefix),
		)
		.map((pair) =>
			secure && !pair.startsWith("__Secure-") ? "__Secure-" + pair : pair,
		)
		.join("; ");
}

function copyCookies(
	source: Headers,
	target: Headers,
	prefix: string,
	secure: boolean,
) {
	for (const cookie of responseCookies(source)) {
		if (
			!cookie
				.split("=", 1)[0]
				?.replace(/^__Secure-/, "")
				.startsWith(prefix)
		)
			continue;
		const parts = cookie.split(";").map((part) => part.trim());
		const pair = parts.shift()!;
		const attrs = parts.filter(
			(part) => !/^(?:path\s*=|domain\s*=|secure$)/i.test(part),
		);
		target.append(
			"set-cookie",
			[
				secure ? pair : pair.replace(/^__Secure-/, ""),
				...attrs,
				"Path=/",
				...(secure ? ["Secure"] : []),
			].join("; "),
		);
	}
}

async function send(
	transport: NonNullable<AllAuthServerOptions["fetch"]>,
	url: string,
	headers: Headers,
	body?: string,
) {
	let response: Response;
	try {
		response = await transport(url, {
			method: body === undefined ? "GET" : "POST",
			headers,
			body,
			credentials: "omit",
			cache: "no-store",
			redirect: "error",
			signal: AbortSignal.timeout(15_000),
		});
	} catch {
		throw failure(503, "ALLAUTH_UNAVAILABLE");
	}
	// No raw upstream body or credentials in the thrown error, including non-JSON responses.
	let value: unknown;
	try {
		value = await response.json();
	} catch {
		if (response.ok) invalidResponse();
	}
	if (!response.ok) {
		const code =
			object(value) &&
			typeof value.code === "string" &&
			/^[A-Z0-9_]{1,100}$/.test(value.code)
				? value.code
				: "ALLAUTH_REQUEST_FAILED";
		throw failure(response.status, code, response.headers.get("retry-after"));
	}
	if (response.redirected) invalidResponse();
	return { value, headers: response.headers };
}

function credential(key: string | undefined) {
	if (!key || !/^aabk_[a-f0-9-]{36}_[A-Za-z0-9_-]{43}$/.test(key)) {
		throw new TypeError(
			"Supply the server-only backend credential for this operation.",
		);
	}
	return new Headers({
		accept: "application/json",
		"allauth-backend-key": key,
	});
}

function actor(input: ManagedActor, override?: OperatorOverride) {
	return {
		organizationId: input.organizationId,
		actorId: input.actorId,
		...(override?.operator === true ? { operator: true } : {}),
	};
}

/** Explicit authorization requirements from the receiving service. */
export interface MachineAccess {
	audience: string;
	scopes: readonly string[];
}

const machineIdPattern =
	/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const tokenPattern = /^aamt_[A-Za-z0-9_-]{43}$/;
function validScopes(values: unknown): values is string[] {
	return (
		Array.isArray(values) &&
		values.length > 0 &&
		values.length <= 16 &&
		new Set(values).size === values.length &&
		values.every(
			(v: unknown) =>
				string(v) &&
				v.length <= 80 &&
				/^[a-z][a-z0-9._-]*:[a-z][a-z0-9._-]*$/.test(v),
		)
	);
}

function machineClient(
	transport: NonNullable<AllAuthServerOptions["fetch"]>,
	url: string,
	key: string | undefined,
) {
	async function call(body: Record<string, unknown>, bearer?: string) {
		if (!key || !/^aamk_[A-Za-z0-9_-]{43}$/.test(key))
			throw new TypeError("Supply a server-only machine key.");
		const headers = new Headers({
			"allauth-machine-key": key,
			"content-type": "application/json",
			accept: "application/json",
		});
		if (bearer) headers.set("authorization", "Bearer " + bearer);
		const { value } = await send(transport, url, headers, JSON.stringify(body));
		if (!object(value)) invalidResponse();
		return value;
	}
	function requirements({ audience, scopes }: MachineAccess) {
		if (
			!string(audience) ||
			!machineIdPattern.test(audience) ||
			!validScopes(scopes)
		)
			throw new TypeError("Supply a machine audience and required scopes.");
		return { audience, scopes: [...scopes] };
	}
	function grant(value: Record<string, unknown>, access: MachineAccess) {
		const { id, audience, expiresAt, scopes } = value;
		if (
			!string(id) ||
			!machineIdPattern.test(id) ||
			audience !== access.audience ||
			!string(expiresAt) ||
			!(Date.parse(expiresAt) > Date.now()) ||
			!validScopes(scopes) ||
			!access.scopes.every((s) => scopes.includes(s))
		)
			invalidResponse();
		return { id, audience: access.audience, scopes: [...scopes], expiresAt };
	}
	function machine(value: Record<string, unknown>, access: MachineAccess) {
		if (!string(value.machineId) || !machineIdPattern.test(value.machineId))
			invalidResponse();
		return { ...grant(value, access), machineId: value.machineId };
	}
	return {
		/** Issue a short-lived token for an administrator-approved audience and scope set. */
		async issue({
			audience,
			scopes,
			expiresInSeconds,
		}: MachineAccess & { expiresInSeconds?: number }) {
			const access = requirements({ audience, scopes });
			if (
				expiresInSeconds !== undefined &&
				(!Number.isInteger(expiresInSeconds) ||
					expiresInSeconds < 1 ||
					expiresInSeconds > 3600)
			)
				throw new TypeError(
					"Machine token lifetime must be between 1 and 3600 seconds.",
				);
			const value = await call({
				action: "issue",
				...access,
				expiresInSeconds,
			});
			const record = machine(value, access);
			if (
				!string(value.token) ||
				!tokenPattern.test(value.token) ||
				record.scopes.length !== access.scopes.length
			)
				invalidResponse();
			return { ...record, token: value.token };
		},
		/** Introspect a machine token with the intended recipient's own machine key. */
		async verify({
			token,
			audience,
			scopes,
		}: MachineAccess & { token: string }) {
			if (!string(token) || !tokenPattern.test(token))
				throw new TypeError("Invalid machine token.");
			const access = requirements({ audience, scopes });
			const value = await call(
				{ action: "verify", scopes: access.scopes },
				token,
			);
			if (value.kind !== "machine") invalidResponse();
			return { kind: "machine" as const, ...machine(value, access) };
		},
		/** Introspect an organization-owned key against a trusted tenant and receiving machine. */
		async verifyOrganizationKey({
			key: credential,
			organizationId,
			audience,
			scopes,
		}: MachineAccess & { key: string; organizationId: string }) {
			if (
				!string(credential) ||
				!/^aaok_[A-Za-z0-9_-]{43}$/.test(credential) ||
				!string(organizationId) ||
				organizationId.length > 160 ||
				/\p{Cc}/u.test(organizationId)
			)
				throw new TypeError(
					"Invalid organization key or organization identifier.",
				);
			const access = requirements({ audience, scopes });
			const value = await call(
				{
					action: "verifyOrganizationKey",
					organizationId,
					scopes: access.scopes,
				},
				credential,
			);
			if (
				value.kind !== "organization" ||
				value.organizationId !== organizationId
			)
				invalidResponse();
			return {
				kind: "organization" as const,
				...grant(value, access),
				organizationId,
			};
		},
		/** Revoke one token as its issuer or its audience. */
		async revoke({ id }: { id: string }) {
			if (!string(id) || !machineIdPattern.test(id))
				throw new TypeError("Invalid machine token identifier.");
			const value = await call({ action: "revoke", id });
			if (value.revoked !== true) invalidResponse();
			return { revoked: true as const };
		},
	};
}

/** Identify exactly one authenticated customer in this application. */
export type BillingSubject =
	| { userId: string; organizationId?: never }
	| { organizationId: string; userId?: never };

/** Every specified requirement must pass. */
export type BillingRequirements = {
	plan?: string;
	entitlement?: string;
	minimumSeats?: number;
} & ({ plan: string } | { entitlement: string } | { minimumSeats: number });

/** A provider operation identified by a stable application event ID. */
export interface BillingEvent {
	feature: string;
	value: number;
	idempotencyKey: string;
}

function billingClient(
	transport: NonNullable<AllAuthServerOptions["fetch"]>,
	url: URL,
	secret: string | undefined,
) {
	function hex(bytes: ArrayBuffer) {
		return Array.from(new Uint8Array(bytes), (n) =>
			n.toString(16).padStart(2, "0"),
		).join("");
	}
	function code(value: unknown) {
		if (!string(value) || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$/.test(value))
			throw new TypeError("Invalid billing code.");
		return value;
	}
	async function call(
		subject: BillingSubject,
		action: string,
		fields: Record<string, unknown>,
	) {
		if (!secret || !/^aatu_[\w-]{43}$/.test(secret))
			throw new TypeError("Supply a server-only billing usage key.");
		if (
			!object(subject) ||
			Object.keys(subject).length !== 1 ||
			(!Object.hasOwn(subject, "userId") &&
				!Object.hasOwn(subject, "organizationId"))
		)
			throw new TypeError("Select exactly one billing subject.");
		const field = Object.hasOwn(subject, "userId")
			? "userId"
			: "organizationId";
		const id = subject[field];
		if (!string(id) || id.length > 160)
			throw new TypeError("Invalid billing subject.");
		const body = JSON.stringify({
			action,
			subject: { [field]: id },
			...fields,
		});
		const timestamp = String(Math.floor(Date.now() / 1000));
		const digest = hex(
			await crypto.subtle.digest("SHA-256", encoder.encode(body)),
		);
		const message = [timestamp, "POST", url.pathname, digest].join("\n");
		const key = await crypto.subtle.importKey(
			"raw",
			encoder.encode(secret),
			algorithm,
			false,
			["sign"],
		);
		const signature = hex(
			await crypto.subtle.sign("HMAC", key, encoder.encode(message)),
		);
		const { value } = await send(
			transport,
			url.href,
			new Headers({
				accept: "application/json",
				"content-type": "application/json",
				"x-allauth-usage-timestamp": timestamp,
				"x-allauth-usage-signature": signature,
			}),
			body,
		);
		if (!object(value)) invalidResponse();
		return value;
	}
	async function report(
		subject: BillingSubject,
		action: "usage" | "seats",
		{ feature, value, idempotencyKey }: BillingEvent,
	) {
		if (
			!Number.isInteger(value) ||
			value < (action === "usage" ? 1 : 0) ||
			value > 1_000_000_000
		)
			throw new TypeError("Invalid metered amount.");
		const response = await call(subject, action, {
			feature: code(feature),
			value,
			idempotencyKey: code(idempotencyKey),
		});
		if (typeof response.queued !== "boolean") invalidResponse();
		return { queued: response.queued };
	}
	return {
		/** Check an entitlement, plan or seat threshold on a current subscription. */
		async guard(
			subject: BillingSubject,
			{ plan, entitlement, minimumSeats }: BillingRequirements,
		) {
			if (
				(plan === undefined &&
					entitlement === undefined &&
					minimumSeats === undefined) ||
				(minimumSeats !== undefined &&
					(!Number.isInteger(minimumSeats) ||
						minimumSeats < 1 ||
						minimumSeats > 1_000_000))
			)
				throw new TypeError("Supply valid subscription requirements.");
			const response = await call(subject, "guard", {
				plan: plan === undefined ? undefined : code(plan),
				entitlement: entitlement === undefined ? undefined : code(entitlement),
				minimumSeats,
			});
			if (typeof response.allowed !== "boolean") invalidResponse();
			return response.allowed;
		},
		/** Ask the configured billing service for feature access. */
		async check(subject: BillingSubject, feature: string) {
			const response = await call(subject, "check", { feature: code(feature) });
			if (typeof response.allowed !== "boolean") invalidResponse();
			return response.allowed;
		},
		/** Record positive usage with an idempotency key. May incur customer charges. */
		usage: (subject: BillingSubject, event: BillingEvent) =>
			report(subject, "usage", event),
		/** Set absolute headcount on a supported provider. May incur customer charges. */
		seats: (subject: BillingSubject, event: BillingEvent) =>
			report(subject, "seats", event),
	};
}

/** Create a project-scoped server client. No caller-supplied URL, token or HTTP headers select authority. */
export function createAllAuthServer(options: AllAuthServerOptions) {
	const { project, proxySecret, directoryKey, organizationsKey } = options;
	if (
		!string(project) ||
		!/^[a-z][a-z0-9-]{1,47}$/.test(project) ||
		[
			"admin",
			"platform",
			"auth",
			"api",
			"allauth",
			"public",
			"internal",
		].includes(project)
	) {
		throw new TypeError("Invalid AllAuth project slug.");
	}
	const service = origin(options.allauthURL ?? "https://allauth.co");
	const app =
		options.appOrigin === undefined ? undefined : origin(options.appOrigin);
	if (
		(app || proxySecret !== undefined) &&
		(!app || !proxySecret || !/^[a-f0-9]{64}$/.test(proxySecret))
	) {
		throw new TypeError(
			"Supply both the application origin and server-only proxy secret.",
		);
	}
	if (directoryKey && directoryKey === organizationsKey) {
		throw new TypeError(
			"Directory and organization credentials must be separate.",
		);
	}
	const base = `${service.origin}/api/projects/${project}/auth`;
	const prefix = `allauth_project_${project}.`;
	const transport =
		options.fetch ?? ((url, init) => globalThis.fetch(url, init));

	async function signed(request: Request, path: string, body?: string) {
		if (!app || !proxySecret)
			throw new TypeError(
				"Session checks require the application origin and proxy secret.",
			);
		const target = base + path;
		const url = new URL(target);
		const headers = new Headers({
			accept: "application/json",
			origin: app.origin,
			cookie: projectCookies(
				request.headers,
				prefix,
				app.protocol === "http:" && service.protocol === "https:",
			),
		});
		await signProxyRequest(
			headers,
			proxySecret,
			url,
			body === undefined ? "GET" : "POST",
			app.origin,
			"",
			encoder.encode(body ?? ""),
		);
		if (body !== undefined) headers.set("content-type", "application/json");
		const agent = request.headers.get("user-agent");
		if (agent) headers.set("user-agent", agent);
		return send(transport, target, headers, body);
	}

	/** Return the latest authenticated identity or null. Transport and admission failures throw. */
	async function getSession(
		request: Request,
		{ responseHeaders }: SessionOptions = {},
	) {
		const result = await signed(
			request,
			responseHeaders ? "/get-session" : "/get-session?disableRefresh=true",
		);
		const principal = parseSession(result.value);
		if (responseHeaders)
			copyCookies(
				result.headers,
				responseHeaders,
				prefix,
				app?.protocol === "https:",
			);
		return principal;
	}

	/** Require an active user. Guest and support sessions need explicit opt-in. */
	async function requireSession(
		request: Request,
		guard: SessionGuardOptions = {},
	) {
		const principal = await getSession(request, guard);
		if (!principal) throw failure(401, "SESSION_REQUIRED");
		if (
			(principal.user.isAnonymous && !guard.allowAnonymous) ||
			(principal.session.impersonatedBy && !guard.allowImpersonation) ||
			(guard.requireVerifiedEmail && !principal.user.emailVerified)
		) {
			throw failure(403, "SESSION_RESTRICTED");
		}
		return principal;
	}

	/** Ask the live realm about one explicit organization. A refusal or outage cannot grant access. */
	async function hasPermission(
		request: Request,
		{ organizationId, permissions }: OrganizationPermission,
	) {
		if (
			!string(organizationId) ||
			!object(permissions) ||
			!Object.keys(permissions).length ||
			!Object.values(permissions).every(
				(actions) =>
					Array.isArray(actions) && actions.length && actions.every(string),
			)
		) {
			throw new TypeError(
				"Provide an organization and nonempty permission requirements.",
			);
		}
		const { value } = await signed(
			request,
			"/organization/has-permission",
			JSON.stringify({ organizationId, permissions }),
		);
		if (
			!object(value) ||
			typeof value.success !== "boolean" ||
			value.error != null
		)
			invalidResponse();
		return value.success;
	}

	/** Reject requests that lack the supplied organization permissions. */
	async function requirePermission(
		request: Request,
		input: OrganizationPermission,
	) {
		if (!(await hasPermission(request, input)))
			throw failure(403, "PERMISSION_REQUIRED");
	}

	async function list<K extends keyof DirectoryRows>(
		collection: K,
		input: PageOptions,
		filters: { organizationId?: string; userId?: string },
	) {
		const { limit, offset } = page(input);
		const params = new URLSearchParams({
			limit: String(limit),
			offset: String(offset),
		});
		for (const [name, id] of Object.entries(filters)) {
			if (id === undefined) continue;
			if (!string(id)) throw new TypeError("A directory ID must not be empty.");
			params.set(name, id);
		}
		const { value } = await send(
			transport,
			`${base}/service-directory/${collection}?${params}`,
			credential(directoryKey),
		);
		if (
			!object(value) ||
			value.project !== project ||
			!string(value.projectId) ||
			(value.environment !== "development" &&
				value.environment !== "production")
		)
			invalidResponse();
		const rows = checkPage(value, value[collection], input);
		for (const row of rows) {
			if (
				!matchesDirectoryRow(collection, row) ||
				(filters.userId &&
					filters.userId !== (collection === "users" ? row.id : row.userId)) ||
				(filters.organizationId &&
					collection !== "roles" &&
					filters.organizationId !==
						(collection === "organizations" ? row.id : row.organizationId))
			)
				invalidResponse();
		}
		return value as unknown as DirectoryPage & Record<K, DirectoryRows[K][]>;
	}

	const directory = {
		/** Read public user identity and restriction flags. */
		users: (input: PageOptions & { userId?: string } = {}) =>
			list("users", input, { userId: input.userId }),
		/** List organizations or look up one exact organization ID. */
		organizations: (input: PageOptions & { organizationId?: string } = {}) =>
			list("organizations", input, { organizationId: input.organizationId }),
		/** List memberships by user or organization, with optional intersection. */
		members(input: MemberQuery) {
			if (!input.userId && !input.organizationId)
				throw new TypeError("A member filter is required.");
			return list("members", input, {
				userId: input.userId,
				organizationId: input.organizationId,
			});
		},
		/** Read built-in and custom role definitions. */
		roles: (input: PageOptions & { organizationId: string }) =>
			list("roles", input, { organizationId: input.organizationId }),
	};

	async function manage(action: string, fields: Record<string, unknown>) {
		const headers = credential(organizationsKey);
		headers.set("content-type", "application/json");
		const { value } = await send(
			transport,
			base + "/managed-organizations",
			headers,
			JSON.stringify({ ...fields, action }),
		);
		if (!object(value)) invalidResponse();
		return value;
	}

	async function organization(action: string, fields: Record<string, unknown>) {
		const { organization: row } = await manage(action, fields);
		if (
			!object(row) ||
			!string(row.id) ||
			!string(row.name) ||
			!string(row.externalId) ||
			!string(row.slug) ||
			!nullableString(row.logo) ||
			(row.joinPolicy !== "restricted" && row.joinPolicy !== "open") ||
			(fields.organizationId && row.id !== fields.organizationId) ||
			(fields.externalId && row.externalId !== fields.externalId)
		)
			invalidResponse();
		return row as unknown as ManagedOrganization;
	}

	function invitation(row: unknown, organizationId: string) {
		if (
			!object(row) ||
			!string(row.id) ||
			row.organizationId !== organizationId ||
			!string(row.email) ||
			!string(row.status) ||
			!string(row.expiresAt) ||
			!nullableString(row.role)
		)
			invalidResponse();
		return row as unknown as ManagedInvitation;
	}

	async function changeMember(
		action: string,
		input: ManagedMember,
		override?: OperatorOverride,
		role?: ManagedRole,
	) {
		const result = await manage(action, {
			...actor(input, override),
			memberId: input.memberId,
			role,
		});
		const { member, formerOwner } = result;
		if (
			!object(member) ||
			!isMember(member) ||
			member.organizationId !== input.organizationId ||
			member.id !== input.memberId ||
			(formerOwner !== undefined &&
				(!object(formerOwner) ||
					!isMember(formerOwner) ||
					formerOwner.organizationId !== input.organizationId))
		)
			invalidResponse();
		return result as unknown as {
			member: OrganizationMember;
			formerOwner?: OrganizationMember;
		};
	}

	const managedOrganizations = {
		/** Create or retrieve the organization bound to the external ID and initial owner. */
		create(
			input: Omit<ManagedOrganization, "id" | "logo"> & {
				ownerId: string;
				logo?: string | null;
			},
		) {
			const { name, logo, slug, ownerId, externalId, joinPolicy } = input;
			return organization("create", {
				name,
				logo,
				slug,
				ownerId,
				externalId,
				joinPolicy,
			});
		},
		/** Load a managed organization by its AllAuth ID. */
		get: (organizationId: string) => organization("get", { organizationId }),
		/** Change display settings or joining policy. The external ID and slug are immutable. */
		update(input: {
			organizationId: string;
			name?: string;
			logo?: string | null;
			joinPolicy?: ManagedOrganization["joinPolicy"];
		}) {
			const { organizationId, name, logo, joinPolicy } = input;
			return organization("update", { organizationId, name, logo, joinPolicy });
		},
		/** Read the invitation roster on behalf of a live, authorized actor. */
		async listInvitations(
			input: ManagedActor & PageOptions,
			override?: OperatorOverride,
		) {
			const { invitations, ...rest } = await manage("list-invitations", {
				...actor(input, override),
				...page(input),
			});
			const entries = checkPage(rest, invitations, input).map((item) =>
				invitation(item, input.organizationId),
			);
			return {
				...page(input),
				total: rest.total as number,
				invitations: entries,
			};
		},
		/** Issue or explicitly resend an invitation to an organization. */
		async invite(
			input: ManagedActor & {
				email: string;
				role: ManagedRole;
				resend?: boolean;
			},
			override?: OperatorOverride,
		) {
			const { email, role, resend } = input;
			const result = await manage("invite", {
				...actor(input, override),
				email,
				role,
				resend,
			});
			return invitation(result.invitation, input.organizationId);
		},
		/** Revoke a pending invitation. */
		async revokeInvite(
			input: ManagedActor & { invitationId: string },
			override?: OperatorOverride,
		) {
			const result = await manage("revoke-invite", {
				...actor(input, override),
				invitationId: input.invitationId,
			});
			return invitation(result.invitation, input.organizationId);
		},
		/** Change one ordinary member's role. */
		async setMemberRole(
			input: ManagedMember & { role: ManagedRole },
			override?: OperatorOverride,
		) {
			return (
				await changeMember("set-member-role", input, override, input.role)
			).member;
		},
		/** Remove one ordinary member. */
		async removeMember(input: ManagedMember, override?: OperatorOverride) {
			return (await changeMember("remove-member", input, override)).member;
		},
		/** Atomically transfer ownership. A repeated transfer may omit formerOwner. */
		transferOwner: (input: ManagedMember, override?: OperatorOverride) =>
			changeMember("transfer-owner", input, override),
	};

	return {
		getSession,
		billing: billingClient(
			transport,
			new URL("/api/projects/" + project + "/tenant-billing/usage", service),
			options.billingKey,
		),
		machines: machineClient(
			transport,
			service.origin + "/api/projects/" + project + "/machines",
			options.machineKey,
		),
		requireSession,
		hasPermission,
		requirePermission,
		directory,
		managedOrganizations,
	};
}

/** Server client bound to one project. */
export type AllAuthServer = ReturnType<typeof createAllAuthServer>;

/** Authenticated webhook delivery. Deduplicate by deliveryId before applying external effects. */
export interface VerifiedWebhook {
	deliveryId: string;
	id: string;
	type: string;
	timestamp: string;
	data: {
		event: {
			id: string;
			type: string;
			createdAt: string;
			outcome: "success" | "failure" | "blocked";
			metadata: Record<string, unknown>;
			userId?: string;
			actorId?: string;
			organizationId?: string;
			targetId?: string;
			clientId?: string;
		};
		user?: {
			id: string;
			name: string;
			email: string;
			emailVerified: boolean;
			image?: string;
			publicMetadata?: Record<string, unknown>;
		};
	};
}

function decodeKey(value: string) {
	if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) return;
	const decoded = atob(value);
	if (btoa(decoded) !== value) return;
	return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

/** Verify the exact request bytes and a five-minute signing window before parsing an AllAuth webhook. */
export async function verifyWebhook(
	request: Request,
	secret: string,
): Promise<VerifiedWebhook> {
	const bytes = secret.startsWith("whsec_") && decodeKey(secret.slice(6));
	if (!bytes)
		throw new TypeError("Provide the AllAuth webhook signing secret.");
	const invalid = () => failure(400, "INVALID_WEBHOOK");
	const id = request.headers.get("webhook-id");
	const timestamp = request.headers.get("webhook-timestamp");
	const signatures = request.headers.get("webhook-signature");
	if (
		request.method !== "POST" ||
		!id ||
		!/^[A-Za-z0-9_-]{1,160}$/.test(id) ||
		!timestamp ||
		!/^\d{10}$/.test(timestamp) ||
		Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 ||
		!signatures ||
		signatures.length > 4096 ||
		request.bodyUsed ||
		!request.body
	)
		throw invalid();
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [encoder.encode(`${id}.${timestamp}.`)];
	let size = chunks[0]!.length;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.length;
			if (size - chunks[0]!.length > 262_144) {
				void reader.cancel().catch(() => {});
				throw invalid();
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const signed = new Uint8Array(size);
	let offset = 0;
	for (const chunk of chunks) {
		signed.set(chunk, offset);
		offset += chunk.length;
	}
	const key = await crypto.subtle.importKey("raw", bytes, algorithm, false, [
		"verify",
	]);
	for (const candidate of signatures.split(" ")) {
		const digest = candidate.startsWith("v1,") && decodeKey(candidate.slice(3));
		if (!digest || !(await crypto.subtle.verify("HMAC", key, digest, signed)))
			continue;
		let body: unknown;
		try {
			body = JSON.parse(
				new TextDecoder("utf-8", { fatal: true }).decode(
					signed.subarray(chunks[0]!.length),
				),
			);
		} catch {
			throw invalid();
		}
		if (
			!object(body) ||
			!string(body.id) ||
			!string(body.type) ||
			!string(body.timestamp) ||
			!object(body.data) ||
			!object(body.data.event) ||
			body.data.event.id !== body.id ||
			body.data.event.type !== body.type ||
			body.data.event.createdAt !== body.timestamp ||
			!object(body.data.event.metadata) ||
			!string(body.data.event.outcome) ||
			!["success", "failure", "blocked"].includes(body.data.event.outcome)
		)
			throw invalid();
		const user = body.data.user;
		if (
			user !== undefined &&
			(!object(user) ||
				!string(user.id) ||
				typeof user.email !== "string" ||
				typeof user.name !== "string" ||
				typeof user.emailVerified !== "boolean" ||
				(user.image !== undefined && typeof user.image !== "string") ||
				(user.publicMetadata !== undefined && !object(user.publicMetadata)))
		)
			throw invalid();
		return {
			deliveryId: id,
			id: body.id,
			type: body.type,
			timestamp: body.timestamp,
			data: body.data as unknown as VerifiedWebhook["data"],
		};
	}
	throw invalid();
}

export {
	type AllAuthMcpResourceOptions,
	createAllAuthMcpResource,
} from "./mcp-resource";
