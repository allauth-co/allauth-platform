import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import type { AuthEnvironment } from "../configuration";
import { checkedProjectSchema } from "../projects/validation";
import { isNodeRuntime } from "../runtime";

export type DeliveryInput = {
	channel: "sms" | "email";
	provider: string;
	recipient: string;
	status: "accepted" | "delivered" | "failed";
};

function maskedRecipient(channel: DeliveryInput["channel"], value: string) {
	if (channel === "sms") return /^\*{3}\d{4}$/.test(value) ? value : "***";
	const [recipient, domain, extra] = value.split("@");
	if (!recipient || !domain || extra !== undefined) return "***";
	const hint = (part: string) => (/^[a-z0-9]/i.test(part) ? part[0] : "");
	return `${hint(recipient)}***@${hint(domain)}***`;
}

/** Preserve only masked hints and explicitly supported provider names, including on reads. */
export function publicDelivery(input: DeliveryInput): DeliveryInput {
	const { channel, status } = input;
	const name = input.provider.toLowerCase();
	const providers = channel === "sms" ? ["twilio"] : ["resend", "cloudflare"];
	const provider = providers.includes(name) ? name : "unknown";
	return {
		channel,
		status,
		provider,
		recipient: maskedRecipient(channel, input.recipient),
	};
}

/** Write to the selected realm, never sending a raw address or phone number to PostgreSQL. */
export async function recordDelivery(
	database: Pick<Pool, "query">,
	input: DeliveryInput,
) {
	const { channel, provider, recipient, status } = publicDelivery(input);
	await database.query(
		'INSERT INTO "allauthDelivery" (id,channel,provider,recipient,status) VALUES ($1,$2,$3,$4,$5)',
		[randomUUID(), channel, provider, recipient, status],
	);
}

let shared: Pool | undefined;

/** Release the shared email logging connection when shutting down either runtime. */
export async function closeDeliveryPool() {
	const pool = shared;
	shared = undefined;
	await pool?.end();
}

/** Email may be sent while holding an auth transaction that will roll back on failure.
 * Use a separate, bounded connection so logging never depends on that transaction. */
export async function recordEmailDelivery(
	env: AuthEnvironment,
	slug: string | undefined,
	input: DeliveryInput,
) {
	const connectionString = env.HYPERDRIVE?.connectionString || env.DATABASE_URL;
	if (typeof connectionString !== "string" || !connectionString) return;
	const connect = () => {
		const pool = new Pool({
			connectionString,
			max: 2,
			connectionTimeoutMillis: 1500,
			statement_timeout: 1500,
			idleTimeoutMillis: 5000,
			allowExitOnIdle: true,
		});
		pool.on("error", () =>
			console.error("AllAuth delivery log connection failed."),
		);
		return pool;
	};
	const reuse = isNodeRuntime(env) && env === process.env;
	const database = reuse ? (shared ??= connect()) : connect();
	try {
		const client = await database.connect();
		try {
			await client.query("BEGIN");
			let schema = "public";
			if (slug !== undefined) {
				const project = await client.query<{ schemaName: string }>(
					'SELECT "schemaName" FROM public."allauthProject" WHERE slug=$1 FOR KEY SHARE',
					[slug],
				);
				schema = checkedProjectSchema(project.rows[0]?.schemaName ?? "");
			}
			await client.query(`SET LOCAL search_path TO "${schema}", pg_temp`);
			await recordDelivery(client, input);
			await client.query("COMMIT");
		} catch (error) {
			await client.query("ROLLBACK");
			throw error;
		} finally {
			client.release();
		}
	} finally {
		if (!reuse) await database.end();
	}
}
