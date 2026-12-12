import type { RawBuilder } from "kysely";
import { sql } from "kysely";
import * as z from "zod";
import { publicControlEvent } from "../control/event-contract";
import {
	defaultSecurityPolicy,
	securityPolicySchema,
} from "../control/security-policy";
import type { ControlDatabase } from "../control/types";
import { publicProjectUser } from "../projects/project-user-projection";
import { consoleBody } from "./database";
import { ConsoleRequestError } from "./request-error";

export const directoryQuery = z
	.object({
		excludeOrganizationId: z.string().min(1).max(160).optional(),
		search: z.string().trim().max(128).default(""),
		status: z.enum(["all", "verified", "unverified", "banned"]).default("all"),
		mfa: z.enum(["all", "enrolled", "unenrolled"]).default("all"),
		role: z.enum(["all", "admin", "user"]).default("all"),
		sort: z
			.enum(["createdAt", "name", "email", "lastSignInAt"])
			.default("createdAt"),
		direction: z.enum(["asc", "desc"]).default("desc"),
		limit: z.coerce.number().int().min(1).max(100).default(25),
		offset: z.coerce.number().int().min(0).max(100000).default(0),
	})
	.strict();
export function consoleUserListQuery(parameters: URLSearchParams) {
	const input: Record<string, string> = {};
	for (const key of [
		"search",
		"status",
		"mfa",
		"role",
		"sort",
		"direction",
		"limit",
		"offset",
		"excludeOrganizationId",
	]) {
		const value = parameters.get(key);
		if (value !== null) input[key] = value;
	}
	return input;
}

const metadataSchema = z
	.object({
		publicMetadata: z.record(z.string(), z.unknown()).optional(),
		privateMetadata: z
			.record(z.string(), z.unknown())
			.refine(
				(value) => !Object.hasOwn(value, "allauthClerkMigration"),
				"Migration provenance is server-owned.",
			)
			.optional(),
	})
	.strict()
	.refine(
		(value) =>
			value.publicMetadata !== undefined || value.privateMetadata !== undefined,
	);

export async function readConsoleUserMetadata(request: Request) {
	// Bound the UTF-8 stream before parsing, then retain the existing serialized character limit.
	const body = metadataSchema.parse(await consoleBody(request, 256_000));
	if (JSON.stringify(body).length > 64_000) throw new ConsoleRequestError(400);
	return body;
}

/** Replace app-owned private fields and preserve the current migration record in one row update. */
export function privateMetadataAssignment(value: Record<string, unknown>) {
	return sql`"privateMetadata" = ${JSON.stringify(value)}::jsonb ||
		CASE WHEN "privateMetadata" ? 'allauthClerkMigration'
			THEN jsonb_build_object('allauthClerkMigration', "privateMetadata"->'allauthClerkMigration')
			ELSE '{}'::jsonb END`;
}

const wildcard = (text: string) =>
	`%${text.replace(/[\\%_]/g, (character) => `\\${character}`)}%`;
const userFields = sql`u.id,u.name,u.email,u.image,u."emailVerified",u.role,u.banned,u."banReason",u."banExpires",u."createdAt",u."updatedAt",u."publicMetadata",u.username,u."displayUsername",u."twoFactorEnabled",u."isAnonymous"`;
const lastSignIn = (cutoff: Date) =>
	sql`(SELECT max(e."createdAt") FROM "allauthEvent" e WHERE e."userId"=u.id AND e.type='auth.sign-in' AND e.outcome='success' AND e."createdAt">${cutoff})`;
async function auditCutoff(database: ControlDatabase) {
	const row = (
		await sql<{
			policy: unknown;
		}>`SELECT policy FROM "allauthSecurityPolicy" WHERE id='default'`.execute(
			database,
		)
	).rows[0];
	const days = row
		? securityPolicySchema.parse(row.policy).logRetentionDays
		: defaultSecurityPolicy.logRetentionDays;
	return new Date(Date.now() - days * 86400_000);
}
const activeSessions = sql`(SELECT count(*)::int FROM session s WHERE s."userId"=u.id AND s."expiresAt">CURRENT_TIMESTAMP)`;
const safeUser = (
	row: Record<string, unknown>,
): Record<string, unknown> & {
	lastSignInAt: string | null;
	activeSessionCount: number;
} => ({
	...publicProjectUser(row),
	username: typeof row.username === "string" ? row.username : null,
	displayUsername:
		typeof row.displayUsername === "string" ? row.displayUsername : null,
	twoFactorEnabled: row.twoFactorEnabled === true,
	isAnonymous: row.isAnonymous === true,
	lastSignInAt: row.lastSignInAt
		? new Date(row.lastSignInAt as Date | string).toISOString()
		: null,
	activeSessionCount: Number(row.activeSessionCount || 0),
});

/** Search, filtering and sorting are applied before pagination in the selected realm. */
export async function listConsoleUsers(
	database: ControlDatabase,
	raw: unknown,
) {
	const query = directoryQuery.parse(raw);
	const clauses = [sql`true`];
	const cutoff = await auditCutoff(database);
	if (query.excludeOrganizationId) {
		if (
			!(
				await sql`SELECT id FROM organization WHERE id=${query.excludeOrganizationId}`.execute(
					database,
				)
			).rows.length
		)
			throw new ConsoleRequestError(404);
		clauses.push(
			sql`NOT EXISTS(SELECT 1 FROM member m WHERE m."organizationId"=${query.excludeOrganizationId} AND m."userId"=u.id)`,
		);
		clauses.push(sql`coalesce(u."directoryDisabled",false)=false`);
	}
	if (query.search) {
		const match = wildcard(query.search);
		clauses.push(
			sql`(u.name ILIKE ${match} ESCAPE '\\' OR u.email ILIKE ${match} ESCAPE '\\' OR u.username ILIKE ${match} ESCAPE '\\' OR u.id=${query.search})`,
		);
	}
	if (query.status === "verified")
		clauses.push(
			sql`u."emailVerified"=true AND coalesce(u.banned,false)=false`,
		);
	if (query.status === "unverified")
		clauses.push(
			sql`u."emailVerified"=false AND coalesce(u.banned,false)=false`,
		);
	if (query.status === "banned") clauses.push(sql`u.banned=true`);
	if (query.mfa === "enrolled") clauses.push(sql`u."twoFactorEnabled" IS TRUE`);
	if (query.mfa === "unenrolled")
		clauses.push(sql`u."twoFactorEnabled" IS NOT TRUE`);
	const hasAdminRole = sql`EXISTS(SELECT 1 FROM unnest(string_to_array(coalesce(u.role,''),',')) AS assigned(role) WHERE btrim(assigned.role)='admin')`;
	if (query.role !== "all")
		clauses.push(
			query.role === "admin" ? hasAdminRole : sql`NOT(${hasAdminRole})`,
		);
	const where = sql.join(clauses, sql` AND `);
	const sort =
		query.sort === "lastSignInAt"
			? sql`"lastSignInAt"`
			: sql.ref(`u.${query.sort}`);
	const direction = query.direction === "asc" ? sql`ASC` : sql`DESC`;
	const [rows, count] = await Promise.all([
		sql<
			Record<string, unknown>
		>`SELECT ${userFields},${lastSignIn(cutoff)} AS "lastSignInAt",${activeSessions} AS "activeSessionCount" FROM "user" u WHERE ${where} ORDER BY ${sort} ${direction} NULLS LAST,u.id LIMIT ${query.limit} OFFSET ${query.offset}`.execute(
			database,
		),
		sql<{
			count: number;
		}>`SELECT count(*)::int AS count FROM "user" u WHERE ${where}`.execute(
			database,
		),
	]);
	return {
		users: rows.rows.map(safeUser),
		total: count.rows[0]?.count || 0,
		limit: query.limit,
		offset: query.offset,
		lastSignInHistory: "Recorded authentication events within audit retention",
	};
}

const userDetailQuery = z
	.object({
		collection: z
			.enum(["accounts", "sessions", "memberships", "recentEvents"])
			.optional(),
		search: z.string().trim().max(128).optional(),
		limit: z.coerce.number().int().min(1).max(100).optional(),
		offset: z.coerce.number().int().min(0).max(2147483647).optional(),
	})
	.strict()
	.refine(
		(input) =>
			input.collection !== undefined || Object.keys(input).length === 0,
		"Choose a user detail collection before filtering or paging.",
	);

/** Read only the requested subcollection controls. Project resolution is separate. */
export function consoleUserDetailQuery(parameters: URLSearchParams) {
	const input: Record<string, string> = {};
	for (const key of ["collection", "search", "limit", "offset"]) {
		const values = parameters.getAll(key);
		if (values.length > 1) throw new ConsoleRequestError(400);
		if (values.length) input[key] = values[0]!;
	}
	return input;
}

/** Details retain their original bounded summaries except for the selected page. */
export async function getConsoleUser(
	database: ControlDatabase,
	userId: string,
	raw: unknown = {},
) {
	z.string().min(1).max(160).parse(userId);
	const query = userDetailQuery.parse(raw);
	const cutoff = await auditCutoff(database);
	const row = (
		await sql<
			Record<string, unknown>
		>`SELECT ${userFields},${lastSignIn(cutoff)} AS "lastSignInAt",${activeSessions} AS "activeSessionCount"
		FROM "user" u WHERE u.id=${userId}`.execute(database)
	).rows[0];
	if (!row) throw new ConsoleRequestError(404);

	async function page(
		collection: NonNullable<typeof query.collection>,
		fields: RawBuilder<unknown>,
		source: RawBuilder<unknown>,
		filter: RawBuilder<unknown>,
		order: RawBuilder<unknown>,
	) {
		const selected = query.collection === collection;
		const limit =
			(selected ? query.limit : undefined) ??
			(collection === "recentEvents" ? 20 : 100);
		const offset = selected ? (query.offset ?? 0) : 0;
		const filtered =
			selected && query.search ? sql`${source} AND (${filter})` : source;
		const { rows } = await sql<
			Record<string, unknown> & { pageTotal: number }
		>`SELECT ${fields}, (count(*) OVER())::int AS "pageTotal"
			${filtered} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`.execute(
			database,
		);
		// A concurrent revocation or membership change may leave the last page empty.
		const total =
			rows[0]?.pageTotal ??
			(offset
				? (
						await sql<{
							total: number;
						}>`SELECT count(*)::int AS total ${filtered}`.execute(database)
					).rows[0]!.total
				: 0);
		return {
			rows: rows.map(({ pageTotal: _count, ...value }) => value),
			pagination: { total, limit, offset },
		};
	}
	const match = wildcard(query.search ?? "");
	const [accounts, sessions, memberships, events, passkeys] = await Promise.all(
		[
			page(
				"accounts",
				sql`id, "providerId", "createdAt"`,
				sql`FROM account WHERE "userId"=${userId}`,
				sql`"providerId" ILIKE ${match} OR id=${query.search}`,
				sql`"createdAt" DESC, id DESC`,
			),
			page(
				"sessions",
				sql`id, "createdAt", "expiresAt", "ipAddress", "userAgent", "impersonatedBy"`,
				sql`FROM session WHERE "userId"=${userId} AND "expiresAt">CURRENT_TIMESTAMP`,
				sql`id=${query.search} OR "ipAddress" ILIKE ${match} OR "userAgent" ILIKE ${match}`,
				sql`"createdAt" DESC, id DESC`,
			),
			page(
				"memberships",
				sql`m.id, m.role, m."createdAt", o.id AS "organizationId", o.name, o.slug, o.logo,
				EXISTS(SELECT 1 FROM "allauthDirectoryMembership" d WHERE d."memberId"=m.id) AS "directoryManaged"`,
				sql`FROM member m JOIN organization o ON o.id=m."organizationId" WHERE m."userId"=${userId}`,
				sql`o.id=${query.search} OR o.name ILIKE ${match} OR o.slug ILIKE ${match} OR m.role ILIKE ${match}`,
				sql`o.name, m.id`,
			),
			page(
				"recentEvents",
				sql`id, type, outcome, "actorId", "userId", "organizationId", "clientId", "targetId", "ipAddress", "userAgent", "createdAt", metadata`,
				sql`FROM "allauthEvent" WHERE "userId"=${userId} AND "createdAt">${cutoff}`,
				sql`id=${query.search} OR type ILIKE ${match} OR outcome ILIKE ${match}`,
				sql`"createdAt" DESC, id DESC`,
			),
			sql<{
				count: number;
			}>`SELECT count(*)::int AS count FROM passkey WHERE "userId"=${userId}`.execute(
				database,
			),
		],
	);
	return {
		user: safeUser(row),
		accounts: accounts.rows,
		sessions: sessions.rows,
		memberships: memberships.rows,
		recentEvents: events.rows.map(publicControlEvent),
		passkeyCount: passkeys.rows[0]?.count || 0,
		pagination: {
			accounts: accounts.pagination,
			sessions: sessions.pagination,
			memberships: memberships.pagination,
			recentEvents: events.pagination,
		},
	};
}
