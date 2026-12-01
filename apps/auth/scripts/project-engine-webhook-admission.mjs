import { webhookEventTypes } from "../lib/control/webhook-event-types.mjs";

/** @typedef {Pick<import("pg").PoolClient, "query">} Database */

/** @param {string} schemaName */
function checkedSchema(schemaName) {
	if (!/^allauth_project_[a-f0-9]{32}$/.test(schemaName))
		throw new Error("Invalid project storage namespace.");
	return schemaName;
}

/** Fail closed for ambiguous credential records and inconsistent live sessions.
 * @param {Database} database
 * @param {string} schemaName
 */
export async function ownedWebhookAccountsSupported(database, schemaName) {
	const schema = checkedSchema(schemaName);
	const { rows } = await database.query(
		`SELECT NOT (
			EXISTS (SELECT 1 FROM "${schema}"."twoFactor" GROUP BY "userId" HAVING count(*) > 1) OR
			EXISTS (SELECT 1 FROM "${schema}"."account" WHERE "providerId"='credential' GROUP BY "userId" HAVING count(*) > 1) OR
			EXISTS (SELECT 1 FROM "${schema}"."session" s JOIN "${schema}"."user" u ON u.id=s."userId"
				WHERE s."expiresAt">statement_timestamp() AND (
					u.banned IS TRUE OR u."directoryDisabled" IS TRUE OR
					(u."isAnonymous" IS TRUE AND (u."directoryManaged" IS TRUE OR
						EXISTS (SELECT 1 FROM "${schema}"."scimUser" d WHERE d."userId"=u.id)))
				))
		) AS supported`,
	);
	return rows[0]?.supported === true;
}

/** @param {Database} database
 * @param {string} schemaName
 * @returns {Promise<{ configured: boolean, unsupported: boolean } | undefined>}
 */
async function storedProjectWebhookSelectors(database, schemaName) {
	const schema = checkedSchema(schemaName);
	const {
		rows: [configuration],
	} = await database.query(
		`SELECT EXISTS (SELECT 1 FROM "${schema}"."allauthWebhookEndpoint") AS configured,
			EXISTS (SELECT 1 FROM "${schema}"."allauthWebhookEndpoint"
				WHERE jsonb_typeof("eventTypes") IS DISTINCT FROM 'array'
				OR "eventTypes" = '[]'::jsonb OR NOT ("eventTypes" <@ $1::jsonb)) AS unsupported`,
		[JSON.stringify(webhookEventTypes)],
	);
	return configuration;
}

/** @param {Database} database
 * @param {string} schemaName
 */
export async function assertOwnedProjectWebhookAdmission(database, schemaName) {
	const configuration = await storedProjectWebhookSelectors(
		database,
		schemaName,
	);
	if (
		!configuration ||
		(configuration.configured &&
			(configuration.unsupported ||
				!(await ownedWebhookAccountsSupported(database, schemaName))))
	)
		throw new Error(
			"The project has invalid configured webhooks or inconsistent account records.",
		);
}
