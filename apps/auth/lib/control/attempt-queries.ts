import { sql } from "kysely";
import * as z from "zod";
import type { ControlDatabase, ControlOutcome } from "./types";

/** Grouping is restricted to administrator reads of a single environment. */
export const attemptQuery = z.strictObject({
	scope: z.literal("admin").default("admin"),
	kind: z.enum(["all", "sign-in", "sign-up"]).default("all"),
	status: z.enum(["success", "failure", "incomplete", "blocked"]).optional(),
	userId: z.string().trim().min(1).max(160).optional(),
	limit: z.coerce.number().int().min(1).max(50).default(25),
	offset: z.coerce.number().int().min(0).max(100000).default(0),
});

export type AuthAttempt = {
	id: string;
	kind: "sign-in" | "sign-up";
	status: ControlOutcome | "incomplete";
	link: "attempt" | "session" | "single";
	userId: string | null;
	firstAt: string;
	lastAt: string;
	count: number;
	steps: {
		id: string;
		method: string | null;
		type: string;
		outcome: ControlOutcome;
		createdAt: string;
	}[];
};

export type AttemptPage = {
	attempts: AuthAttempt[];
	total: number;
	retentionDays: number;
};

/**
 * The caller locks the current administrator and selects one schema. Filter
 * retention before grouping and paginate groups rather than individual rows.
 * Do not project metadata, target IDs, raw group keys or browser attributes.
 */
export async function queryAuthAttempts(
	database: ControlDatabase,
	filters: z.infer<typeof attemptQuery>,
	retentionDays: number,
): Promise<AttemptPage> {
	const from = new Date(Date.now() - retentionDays * 86_400_000);
	const { kind, status, userId, limit, offset } = filters;
	const { rows } = await sql<{ total: string; attempts: AuthAttempt[] }>`
		WITH retained AS (
			SELECT id,type,outcome,"createdAt","userId","targetId",
				CASE
					WHEN type='auth.session-task-required' AND metadata->>'action'='select-organization' THEN 'Organization selection'
					WHEN type='auth.session-task-required' AND metadata->>'action'='enroll-mfa' THEN 'Authenticator setup'
					WHEN type='auth.session-task-required' AND metadata->>'action'='verify-sms' THEN 'SMS'
					WHEN metadata->>'path' IN ('/sign-in/email','/sign-up/email') THEN 'Email and password'
					WHEN metadata->>'path'='/sign-in/username' THEN 'Username'
					WHEN metadata->>'path'='/sign-in/email-otp' THEN 'Email code'
					WHEN metadata->>'path'='/magic-link/verify' THEN 'Magic link'
					WHEN metadata->>'path' IN ('/sign-in/phone-number','/sign-up/phone-number') THEN 'Phone'
					WHEN metadata->>'path' LIKE '/sso/%' THEN 'Enterprise SSO'
					WHEN metadata->>'path' LIKE '/callback/%' OR metadata->>'path'='/sign-in/social' THEN 'Social'
					WHEN metadata->>'path'='/passkey/verify-authentication' THEN 'Passkey'
					WHEN metadata->>'path'='/two-factor/verify-totp' THEN 'Authenticator'
					WHEN metadata->>'path'='/two-factor/verify-backup-code' THEN 'Recovery code'
				END AS method,
				CASE WHEN "authAttemptId" IS NOT NULL THEN 'a:'||"authAttemptId"::text
					WHEN type IN ('session.created','auth.sign-in') AND outcome='success'
						AND NULLIF("targetId",'') IS NOT NULL AND NULLIF("userId",'') IS NOT NULL
						THEN 's:'||jsonb_build_array("userId","targetId")::text
					ELSE 'e:'||id END AS bucket
			FROM "allauthEvent"
			WHERE "createdAt">=${from} AND "createdAt"<=statement_timestamp() AND (
				type IN ('auth.sign-in','auth.mfa-required','auth.session-task-required','session.created')
				OR ("authAttemptId" IS NOT NULL AND type IN ('auth.session-task-completed',
					'mfa.enrollment-started','mfa.verified','auth.sms-factor-verified','security.sign-in-failed','account.linked','auth.phone-verified'))
				OR (type='user.created' AND (
					metadata->>'path' IN ('/sign-up/email','/sign-up/phone-number','/sign-in/email-otp',
						'/sign-in/social','/magic-link/verify','/sign-in/phone-number')
					OR metadata->>'path' ~ '^/(callback|sso/callback|sso/saml2/sp/acs)/[^/]+$'
				))
			)
		), anchors AS (
			SELECT bucket,
				max("targetId") FILTER (WHERE type='auth.sign-in' AND outcome='success') AS issued,
				count(DISTINCT "userId")>1 OR count(*) FILTER (WHERE type='auth.sign-in' AND outcome='success')>1 AS ambiguous
			FROM retained GROUP BY bucket
		), linked AS (
			SELECT r.id,r.type,r.method,r.outcome,r."userId",r."createdAt",
				CASE WHEN ambiguous THEN 'e:'||r.id ELSE r.bucket END AS key
			FROM retained r JOIN anchors USING (bucket)
			WHERE r.type<>'session.created' OR (NOT ambiguous AND r."targetId"=issued)
		), grouped AS (
			SELECT key,min(id) AS id,max("userId") AS "userId",min("createdAt") AS "firstAt",max("createdAt") AS "lastAt",
				count(*)::int AS count,
				CASE WHEN bool_or(type='user.created') THEN 'sign-up' ELSE 'sign-in' END AS kind,
				CASE WHEN bool_or(type IN ('auth.sign-in','user.created','auth.session-task-completed') AND outcome='success') THEN 'success'
					WHEN bool_or(type IN ('auth.mfa-required','auth.session-task-required')) THEN 'incomplete'
					WHEN bool_or(outcome='blocked') THEN 'blocked'
					WHEN bool_or(outcome='failure') THEN 'failure' ELSE 'incomplete' END AS status,
				CASE WHEN key LIKE 'a:%' THEN 'attempt'
					WHEN key LIKE 's:%' AND count(*)>1 THEN 'session' ELSE 'single' END AS link
			FROM linked GROUP BY key HAVING bool_or(type IN ('auth.sign-in','user.created',
				'auth.mfa-required','auth.session-task-required','auth.session-task-completed','security.sign-in-failed'))
		), matched AS (
			SELECT * FROM grouped WHERE true
				${kind === "all" ? sql`` : sql`AND kind=${kind}`}
				${status ? sql`AND status=${status}` : sql``}
				${userId ? sql`AND "userId"=${userId}` : sql``}
		), page AS (
			SELECT * FROM matched ORDER BY "lastAt" DESC,id DESC LIMIT ${limit} OFFSET ${offset}
		), steps AS (
			SELECT l.key,l.id,l.type,l.method,l.outcome,l."createdAt",
				row_number() OVER(PARTITION BY l.key ORDER BY l."createdAt",l.id) AS step
			FROM linked l JOIN page p USING (key)
		), timelines AS (
			SELECT key,jsonb_agg(jsonb_build_object('id',id,'type',type,'method',method,'outcome',outcome,
				'createdAt',"createdAt") ORDER BY step) AS steps
			FROM steps WHERE step<=25 GROUP BY key
		)
		SELECT (SELECT count(*)::text FROM matched) AS total,
			COALESCE(jsonb_agg(jsonb_build_object(
				'id',p.id,'kind',p.kind,'status',p.status,'link',p.link,'userId',p."userId",
				'firstAt',p."firstAt",'lastAt',p."lastAt",'count',p.count,'steps',t.steps)
				ORDER BY p."lastAt" DESC,p.id DESC),'[]'::jsonb) AS attempts
		FROM page p JOIN timelines t USING (key)
	`.execute(database);
	return {
		attempts: rows[0]?.attempts ?? [],
		total: Number(rows[0]?.total ?? 0),
		retentionDays,
	};
}
