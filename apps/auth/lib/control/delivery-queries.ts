import { sql } from "kysely";
import * as z from "zod";
import type { DeliveryInput } from "../managed/delivery";
import { publicDelivery } from "../managed/delivery";
import type { ControlDatabase } from "./types";

export const deliveryQuery = z.strictObject({
	scope: z.literal("admin").default("admin"),
	channel: z.enum(["email", "sms"]),
	status: z.enum(["accepted", "delivered", "failed"]).optional(),
	limit: z.coerce.number().int().min(1).max(100).default(25),
	offset: z.coerce.number().int().min(0).max(100000).default(0),
});

export type DeliveryPage = {
	deliveries: (DeliveryInput & { id: string; createdAt: string })[];
	total: number;
	retentionDays: number;
};

/** Query only the selected administrator's realm and hide expired records between maintenance runs. */
export async function queryDeliveries(
	database: ControlDatabase,
	query: z.infer<typeof deliveryQuery>,
	retentionDays: number,
): Promise<DeliveryPage> {
	const from = new Date(Date.now() - retentionDays * 86_400_000);
	const { channel, status, limit, offset } = query;
	const predicate = sql`channel=${channel} AND "createdAt" >= ${from}
		${status ? sql`AND status=${status}` : sql``}`;
	const records = await sql<DeliveryInput & { id: string; createdAt: Date }>`
		SELECT id,channel,provider,recipient,status,"createdAt" FROM "allauthDelivery"
		WHERE ${predicate} ORDER BY "createdAt" DESC, id DESC LIMIT ${limit} OFFSET ${offset}
	`.execute(database);
	const count = await sql<{ total: string }>`
		SELECT count(*) AS total FROM "allauthDelivery" WHERE ${predicate}
	`.execute(database);
	return {
		deliveries: records.rows.map((row) => ({
			id: row.id,
			...publicDelivery(row),
			createdAt: row.createdAt.toISOString(),
		})),
		total: Number(count.rows[0]?.total ?? 0),
		retentionDays,
	};
}
