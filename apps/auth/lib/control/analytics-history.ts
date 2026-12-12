import { sql } from "kysely";
import * as z from "zod";
import { AnalyticsQueryError, analyticsWindow } from "./analytics-queries";
import type { AnalyticsEntity } from "./analytics-types";
import type { ControlDatabase } from "./types";

const date = z.iso
	.date()
	.min(10)
	.refine((value) => value >= "0002-01-01");
export const analyticsHistoryQuery = z.discriminatedUnion("report", [
	z.strictObject({ report: z.literal("revenue"), from: date, to: date }),
	z.strictObject({
		report: z.literal("retention"),
		entity: z.enum(["users", "organizations"]).default("users"),
		from: date,
		to: date,
	}),
	z.strictObject({
		report: z.literal("user"),
		userId: z
			.string()
			.min(1)
			.max(256)
			.regex(/^[^\u0000-\u001f\u007f]+$/),
		range: z.enum(["7d", "30d", "90d", "6m"]).default("90d"),
		end: date.optional(),
	}),
]);
type HistoryFilters = Exclude<
	z.infer<typeof analyticsHistoryQuery>,
	{ report: "revenue" }
>;
const weeks = [1, 2, 4, 8] as const;
const addDays = (date: string, amount: number) =>
	new Date(Date.parse(date + "T00:00:00Z") + amount * 86_400_000)
		.toISOString()
		.slice(0, 10);

interface HistoryWindow {
	from: string;
	to: string;
	timezone: "UTC";
	collectionStartedAt: string;
	firstCompleteDay: string;
	/** The earlier of yesterday and the selected end date. */
	through: string;
}

/** Calendar weeks of new identities with independent windows relative to each creation date. */
export interface RetentionHistory extends HistoryWindow {
	report: "retention";
	entity: AnalyticsEntity;
	cohorts: {
		from: string;
		to: string;
		size: number | null;
		cells: {
			week: number;
			status: "unknown" | "pending" | "empty" | "complete";
			retained: number | null;
		}[];
	}[];
}

/** Each flag indicates at least one observed occurrence, never a request count. */
export interface UserHistory extends HistoryWindow {
	report: "user";
	days: {
		day: string;
		status:
			| "before-account"
			| "unknown"
			| "partial"
			| "in-progress"
			| "complete";
		sources: ("sign-in" | "session" | "mutation")[];
	}[];
}

async function retentionHistory(
	database: ControlDatabase,
	window: HistoryWindow,
	entity: AnalyticsEntity,
): Promise<RetentionHistory> {
	const { from, to, through, firstCompleteDay } = window;
	const rows = (
		await sql<
			{ start: string; size: number } & Record<
				`week${(typeof weeks)[number]}`,
				number
			>
		>`
		WITH registrations AS (
			SELECT "entityId",("createdAt" AT TIME ZONE 'UTC')::date AS created
			FROM "allauthAnalyticsEntity"
			WHERE "entityType"=${entity} AND NOT anonymous
			AND "createdAt">=(greatest(${from}::date,${firstCompleteDay}::date)::timestamp AT TIME ZONE 'UTC')
			AND "createdAt"<((${through}::date+1)::timestamp AT TIME ZONE 'UTC')
		), returns AS (
			SELECT r."entityId",r.created,
			${sql.join(weeks.map((week) => sql`bool_or(a.day-r.created BETWEEN ${week * 7 - 6} AND ${week * 7}) AS ${sql.id("week" + week)}`))}
			FROM registrations r LEFT JOIN "allauthAnalyticsActivity" a
				ON a."entityType"=${entity} AND a."entityId"=r."entityId"
				AND a.day BETWEEN r.created+1 AND least(r.created+56,${through}::date)
			GROUP BY r."entityId",r.created
		)
		SELECT greatest(${from}::date,date_trunc('week',created::timestamp)::date)::text AS start,
			count(*)::int AS size,
			${sql.join(weeks.map((week) => sql`count(*) FILTER (WHERE ${sql.id("week" + week)})::int AS ${sql.id("week" + week)}`))}
		FROM returns GROUP BY 1
	`.execute(database)
	).rows;
	const counts = new Map(rows.map((row) => [row.start, row]));
	const cohorts: RetentionHistory["cohorts"] = [];
	for (let start = from; start <= to; ) {
		const sunday = addDays(start, (7 - new Date(start).getUTCDay()) % 7);
		const end = sunday < to ? sunday : to;
		const row = counts.get(start);
		const size =
			start < firstCompleteDay || end > through ? null : (row?.size ?? 0);
		cohorts.push({
			from: start,
			to: end,
			size,
			cells: weeks.map((week) => {
				const status =
					start < firstCompleteDay
						? "unknown"
						: size === 0
							? "empty"
							: addDays(end, week * 7) > through
								? "pending"
								: "complete";
				return {
					week,
					status,
					retained: status === "complete" ? (row?.[`week${week}`] ?? 0) : null,
				};
			}),
		});
		start = addDays(end, 1);
	}
	return { ...window, report: "retention", entity, cohorts };
}

async function userHistory(
	database: ControlDatabase,
	window: HistoryWindow,
	userId: string,
): Promise<UserHistory | null> {
	const rows = (
		await sql<{ created: string; day: string | null; sources: number | null }>`
		SELECT (e."createdAt" AT TIME ZONE 'UTC')::date::text AS created,a.day::text AS day,a.sources
		FROM "allauthAnalyticsEntity" e LEFT JOIN "allauthAnalyticsActivity" a
			ON a."entityType"=e."entityType" AND a."entityId"=e."entityId"
			AND a.day BETWEEN ${window.from}::date AND ${window.to}::date
		WHERE e."entityType"='users' AND e."entityId"=${userId} AND NOT e.anonymous AND e."deletedAt" IS NULL
	`.execute(database)
	).rows;
	const account = rows[0];
	if (!account) return null;
	const activity = new Map(rows.map((row) => [row.day, row.sources]));
	const days: UserHistory["days"] = [];
	for (let day = window.from; day <= window.to; day = addDays(day, 1)) {
		const status =
			day < account.created
				? "before-account"
				: day < window.collectionStartedAt.slice(0, 10)
					? "unknown"
					: day > window.through
						? "in-progress"
						: day < window.firstCompleteDay
							? "partial"
							: "complete";
		const sources: UserHistory["days"][number]["sources"] = [];
		const flags =
			status === "before-account" || status === "unknown"
				? 0
				: (activity.get(day) ?? 0);
		if (flags & 1) sources.push("sign-in");
		if (flags & 2) sources.push("session");
		if (flags & 4) sources.push("mutation");
		days.push({ day, status, sources });
	}
	return { ...window, report: "user", days };
}

/** Run only inside the selected administrator's locked realm transaction. */
export async function queryAnalyticsHistory(
	database: ControlDatabase,
	filters: HistoryFilters,
) {
	const now = new Date();
	const { from, to } = analyticsWindow(
		{ bucket: "day", entity: "users", range: "90d", ...filters },
		now,
	);
	const row = (
		await sql<{ startedAt: Date; firstCompleteDay: string }>`
		SELECT "startedAt",((started::date + CASE WHEN started::time='00:00:00'::time THEN 0 ELSE 1 END))::text AS "firstCompleteDay"
		FROM (SELECT "startedAt","startedAt" AT TIME ZONE 'UTC' AS started FROM "allauthAnalyticsCoverage" WHERE id='native-v1') coverage
	`.execute(database)
	).rows[0];
	if (!row)
		throw new AnalyticsQueryError(
			"SERVICE_UNAVAILABLE",
			"Analytics collection has not been initialized.",
		);
	const window: HistoryWindow = {
		from,
		to,
		timezone: "UTC",
		collectionStartedAt: row.startedAt.toISOString(),
		firstCompleteDay: row.firstCompleteDay,
		through: to === now.toISOString().slice(0, 10) ? addDays(to, -1) : to,
	};
	return filters.report === "retention"
		? retentionHistory(database, window, filters.entity)
		: userHistory(database, window, filters.userId);
}
