import { sql } from "kysely";
import { analyticsWindow } from "./analytics-queries";
import type { ControlDatabase } from "./types";

/** Observed Stripe receipts in integer minor units. Never combine currencies or test and live mode. */
export interface RevenueHistory {
	report: "revenue";
	from: string;
	to: string;
	status: "unsupported" | "disabled" | "waiting" | "incomplete" | "observed";
	live: boolean | null;
	enabledAt: string | null;
	lastCheckedAt: string | null;
	pendingRefunds: number;
	currencies: {
		currency: string;
		payments: number;
		refunds: number;
		gross: string;
		refunded: string;
		net: string;
	}[];
}

/** Read only through the locked analytics administrator route and its selected project ID. */
export async function queryRevenueHistory(
	database: ControlDatabase,
	projectId: string | null,
	filters: { from: string; to: string },
): Promise<RevenueHistory> {
	const { from, to } = analyticsWindow({
		bucket: "day",
		entity: "users",
		range: "30d",
		...filters,
	});
	const result: RevenueHistory = {
		report: "revenue",
		from,
		to,
		status: "unsupported",
		live: null,
		enabledAt: null,
		lastCheckedAt: null,
		pendingRefunds: 0,
		currencies: [],
	};
	if (!projectId) return result;
	const data = (
		await sql<{
			provider: string | null;
			enabledAt: Date | null;
			live: boolean;
			lastCheckedAt: Date | null;
			incomplete: boolean;
			pending: number;
			currencies: RevenueHistory["currencies"] | null;
		}>`
	WITH integration AS (
		SELECT p.id, p.environment='production' AS live, i.settings->>'provider' AS provider,
			CASE WHEN i.settings->>'enabled'='true' AND i.settings->>'provider'='stripe' THEN i."revenueEnabledAt" END AS "enabledAt"
		FROM public."allauthProject" p LEFT JOIN public."allauthTenantIntegration" i ON i."projectId"=p.id
		WHERE p.id=${projectId}
	), receipts AS (
		SELECT r.* FROM integration i JOIN public."allauthTenantRevenue" r
		ON i.id=r."projectId" AND i."enabledAt"=r."enabledAt" AND i.live=r.live
	), entries AS (
		SELECT currency,amount,"paidAt" AS stamp, false AS refund,"enabledAt" FROM receipts
		UNION ALL
		SELECT r.currency,f.amount,f."createdAt",true,r."enabledAt" FROM receipts r
		CROSS JOIN LATERAL jsonb_to_recordset(r.refunds) AS f(amount bigint,"createdAt" timestamptz)
	), grouped AS (
		SELECT currency, count(*) FILTER (WHERE NOT refund)::int AS payments,
		count(*) FILTER (WHERE refund)::int AS refunds,
		coalesce(sum(amount) FILTER (WHERE NOT refund),0)::text AS gross,
		coalesce(sum(amount) FILTER (WHERE refund),0)::text AS refunded,
		sum(CASE WHEN refund THEN -amount ELSE amount END)::text AS net
		FROM entries WHERE stamp>="enabledAt" AND stamp>=(${from}::date::timestamp AT TIME ZONE 'UTC')
			AND stamp<((${to}::date+1)::timestamp AT TIME ZONE 'UTC')
		GROUP BY currency
	)
	SELECT i.*, (SELECT max("checkedAt") FROM receipts) AS "lastCheckedAt",
		EXISTS (SELECT 1 FROM receipts WHERE "refreshId" IS NOT NULL OR "checkedAt" IS NULL) AS incomplete,
		(SELECT coalesce(sum(pending),0)::int FROM receipts) AS pending,
		(SELECT jsonb_agg(grouped ORDER BY currency) FROM grouped) AS currencies
	FROM integration i
	`.execute(database)
	).rows[0];
	if (!data || data.provider !== "stripe") return result;
	result.live = data.live;
	if (!data.enabledAt) return { ...result, status: "disabled" };
	result.enabledAt = data.enabledAt.toISOString();
	result.lastCheckedAt = data.lastCheckedAt?.toISOString() ?? null;
	if (data.incomplete) return { ...result, status: "incomplete" };
	result.pendingRefunds = data.pending;
	result.currencies = data.currencies ?? [];
	result.status = result.currencies.length ? "observed" : "waiting";
	return result;
}
