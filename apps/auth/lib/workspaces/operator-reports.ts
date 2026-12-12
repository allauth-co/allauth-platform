import { randomUUID } from "node:crypto";
import { Kysely, PostgresDialect, sql } from "kysely";
import type { Pool } from "pg";
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { rolesInclude } from "../configuration";
import { queryControlAnalytics } from "../control/analytics-queries";
import type { ControlAnalytics } from "../control/analytics-types";
import {
	defaultSecurityPolicy,
	securityPolicySchema,
} from "../control/security-policy";
import type { ControlDatabase, ControlPrincipal } from "../control/types";
import { httpError } from "../http-error";
import { checkedProjectSchema } from "../projects/validation";
import { requireWorkspaceActor } from "./authorization";
import { workspaceAudit, workspaceTransaction } from "./repository";

const id = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const assignment = z.strictObject({
	memberId: id,
	environmentId: id,
	analytics: z.boolean(),
	audit: z.boolean(),
	revision: z.uuid().nullable(),
});
const query = z.discriminatedUnion("report", [
	z.strictObject({
		report: z.literal("analytics"),
		environmentId: id,
		range: z.enum(["7d", "30d", "90d"]).default("30d"),
		entity: z.enum(["users", "organizations"]).default("users"),
	}),
	z.strictObject({
		report: z.literal("audit"),
		environmentId: id,
		offset: z.coerce.number().int().min(0).max(10000).default(0),
	}),
]);

export interface ReportEnvironment {
	id: string;
	name: string;
	environment: string;
	analytics: boolean;
	audit: boolean;
}
export interface WorkspaceReports {
	manage: boolean;
	environments: ReportEnvironment[];
	grants: z.infer<typeof assignment>[];
}
export type OperatorAnalytics = Pick<
	ControlAnalytics,
	"metrics" | "window" | "entity" | "coverage" | "traffic"
>;
export interface OperatorLog {
	events: { type: string; outcome: string; createdAt: string }[];
	more: boolean;
	retentionDays: number;
}

/** A member sees only environments with explicit grants. No roles change here. */
export function listWorkspaceReports(
	principal: ControlPrincipal,
	workspaceId: string,
	env: AuthEnvironment,
): Promise<WorkspaceReports> {
	return workspaceTransaction(env, async (database) => {
		const actor = await requireWorkspaceActor(principal, workspaceId, env, {
			database,
			manage: false,
			lock: true,
		});
		if (actor.workspace.protected) throw httpError("FORBIDDEN");
		const manage = actor.role !== "member";
		const environments = (
			await database.query<ReportEnvironment>(
				`
			SELECT p.id,p.name,p.environment,$3 OR coalesce(g.analytics,false) AS analytics,$3 OR coalesce(g.audit,false) AS audit
			FROM public."allauthProject" p
			LEFT JOIN public."allauthWorkspaceMember" m ON m."workspaceId"=p."workspaceId" AND m."userId"=$2 AND m.role='member'
			LEFT JOIN public."allauthWorkspaceReportGrant" g ON g."memberId"=m.id AND g."projectId"=p.id
			WHERE p."workspaceId"=$1 AND ($3 OR g."projectId" IS NOT NULL)
			ORDER BY p.name,p.environment,p.id
		`,
				[workspaceId, principal.user.id, manage],
			)
		).rows;
		const grants = manage
			? (
					await database.query<WorkspaceReports["grants"][number]>(
						`
			SELECT g."memberId",g."projectId" AS "environmentId",g.analytics,g.audit,g.revision
			FROM public."allauthWorkspaceReportGrant" g
			JOIN public."allauthWorkspaceMember" m ON m.id=g."memberId" AND m.role='member'
			JOIN public."allauthProject" p ON p.id=g."projectId" AND p."workspaceId"=m."workspaceId"
			WHERE p."workspaceId"=$1
		`,
						[workspaceId],
					)
				).rows
			: [];
		return { manage, environments, grants };
	});
}

/** Assign or revoke a report for one current membership and immutable environment. */
export function saveWorkspaceReports(
	principal: ControlPrincipal,
	workspaceId: string,
	input: unknown,
	env: AuthEnvironment,
) {
	const grant = assignment.parse(input);
	return workspaceTransaction(env, async (database) => {
		const actor = await requireWorkspaceActor(principal, workspaceId, env, {
			database,
			lock: true,
		});
		if (actor.workspace.protected) throw httpError("FORBIDDEN");
		const ids = [grant.memberId, grant.environmentId];
		const target = await database.query(
			`
			SELECT m.id FROM public."allauthWorkspaceMember" m JOIN public."allauthProject" p ON p."workspaceId"=m."workspaceId"
			WHERE m.id=$1 AND p.id=$2 AND m."workspaceId"=$3 AND m.role='member' FOR SHARE OF m,p
		`,
			[...ids, workspaceId],
		);
		if (!target.rowCount) throw httpError("NOT_FOUND");
		const current = (
			await database.query<{ revision: string }>(
				`
			SELECT revision FROM public."allauthWorkspaceReportGrant" WHERE "memberId"=$1 AND "projectId"=$2 FOR UPDATE
		`,
				ids,
			)
		).rows[0];
		if ((current?.revision ?? null) !== grant.revision)
			throw httpError("CONFLICT", {
				message: "Access changed. Reload the workspace and try again.",
			});
		if (!grant.analytics && !grant.audit) {
			await database.query(
				'DELETE FROM public."allauthWorkspaceReportGrant" WHERE "memberId"=$1 AND "projectId"=$2',
				ids,
			);
		} else {
			await database.query(
				`
				INSERT INTO public."allauthWorkspaceReportGrant" ("memberId","projectId",analytics,audit,revision)
				VALUES ($1,$2,$3,$4,$5) ON CONFLICT ("memberId","projectId") DO UPDATE SET
				analytics=excluded.analytics,audit=excluded.audit,revision=excluded.revision
			`,
				[...ids, grant.analytics, grant.audit, randomUUID()],
			);
		}
		await workspaceAudit(
			database,
			principal.user.id,
			"workspace.reports.updated",
			grant.memberId,
			workspaceId,
			{
				contextId: grant.environmentId,
				fields: [
					...(grant.analytics ? ["analytics"] : []),
					...(grant.audit ? ["audit"] : []),
				],
			},
		);
		return { saved: true };
	});
}

/** Recheck and lock session, scope, membership and grant in the same transaction as the report. */
export async function readWorkspaceReport(
	principal: ControlPrincipal,
	workspaceId: string,
	params: URLSearchParams,
	pool: Pool,
): Promise<OperatorAnalytics | OperatorLog> {
	const values = Object.fromEntries(params);
	if (params.size !== Object.keys(values).length)
		throw httpError("BAD_REQUEST");
	const filters = query.parse(values);
	if (principal.user.id !== principal.session.userId)
		throw httpError("FORBIDDEN");
	const database: ControlDatabase = new Kysely({
		dialect: new PostgresDialect({ pool }),
	});
	return database.transaction().execute(async (transaction) => {
		const actor = (
			await sql<{ role: string | null; schemaName: string }>`
			SELECT u.role,p."schemaName" FROM public."user" u JOIN public."session" s ON s."userId"=u.id
			JOIN public."allauthWorkspace" w ON w.id=${workspaceId} AND NOT w.protected
			JOIN public."allauthProject" p ON p."workspaceId"=w.id AND p.id=${filters.environmentId}
			WHERE u.id=${principal.user.id} AND s.id=${principal.session.id} AND s."expiresAt">clock_timestamp()
			AND s."impersonatedBy" IS NULL AND u."emailVerified"=true AND u.banned IS DISTINCT FROM true
			AND u."directoryDisabled" IS DISTINCT FROM true AND u."isAnonymous" IS DISTINCT FROM true
			FOR SHARE OF u,s,w,p
		`.execute(transaction)
		).rows[0];
		if (!actor) throw httpError("FORBIDDEN");
		if (!rolesInclude(actor.role, "admin")) {
			const member = (
				await sql<{
					id: string;
					role: string;
				}>`SELECT id,role FROM public."allauthWorkspaceMember"
				WHERE "workspaceId"=${workspaceId} AND "userId"=${principal.user.id} FOR SHARE`.execute(
					transaction,
				)
			).rows[0];
			if (!member) throw httpError("FORBIDDEN");
			if (member.role !== "owner" && member.role !== "admin") {
				const grant = (
					await sql<{ analytics: boolean; audit: boolean }>`
					SELECT analytics,audit FROM public."allauthWorkspaceReportGrant" WHERE "memberId"=${member.id}
					AND "projectId"=${filters.environmentId} FOR SHARE
				`.execute(transaction)
				).rows[0];
				if (member.role !== "member" || grant?.[filters.report] !== true)
					throw httpError("FORBIDDEN");
			}
		}
		await sql`SET LOCAL search_path TO ${sql.id(checkedProjectSchema(actor.schemaName))}`.execute(
			transaction,
		);
		if (filters.report === "analytics") {
			const { metrics, window, coverage, entity, traffic } =
				await queryControlAnalytics(transaction, {
					entity: filters.entity,
					range: filters.range,
					bucket: "week",
				});
			return { metrics, window, coverage, entity, traffic };
		}
		const policy = (
			await sql<{
				policy: unknown;
			}>`SELECT policy FROM "allauthSecurityPolicy" WHERE id='default'`.execute(
				transaction,
			)
		).rows[0];
		const { logRetentionDays: retentionDays } = policy
			? securityPolicySchema.parse(policy.policy)
			: defaultSecurityPolicy;
		const rows = (
			await sql<{ type: string; outcome: string; createdAt: Date }>`
			SELECT allauth_operator_event_type(type) AS type,outcome,"createdAt" FROM "allauthEvent"
			WHERE "createdAt">=statement_timestamp()-${retentionDays}::integer*interval '24 hours' AND "createdAt"<=statement_timestamp()
			ORDER BY "createdAt" DESC,id DESC LIMIT 26 OFFSET ${filters.offset}
		`.execute(transaction)
		).rows;
		return {
			retentionDays,
			more: rows.length > 25 && filters.offset < 10000,
			events: rows
				.slice(0, 25)
				.map((row) => ({ ...row, createdAt: row.createdAt.toISOString() })),
		};
	});
}
