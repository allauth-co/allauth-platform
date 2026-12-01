import { Pool } from "pg";
import lifetimePolicy from "../lib/auth-policy/session-lifetime.json" with { type: "json" };
import { readAuthEngineInventory } from "./auth-engine-inventory.mjs";

/** Report only deployment-wide writer counts and the shared issuer's device session lifetime. */
export async function logDeploymentAuthReceipt(database, env, logger = console) {
	const pool = database ?? new Pool({
		connectionString: env.DATABASE_URL,
		max: 1,
		connectionTimeoutMillis: 3000,
		statement_timeout: 5000,
		query_timeout: 6000,
		options: "-c default_transaction_read_only=on",
	});
	try {
		const inventory = await readAuthEngineInventory(pool, env);
		const projectWriters = {
			production: { allauth: 0, legacy: 0, unavailable: 0 },
			development: { allauth: 0, legacy: 0, unavailable: 0 },
		};
		for (const { environment, effectiveWriter } of inventory.projects) {
			if (!Object.hasOwn(projectWriters, environment) ||
				!Object.hasOwn(projectWriters[environment], effectiveWriter)) {
				throw new Error("Unknown project writer or environment.");
			}
			projectWriters[environment][effectiveWriter]++;
		}
		// Both device token writers use the shared platform authentication policy.
		const { rows } = await pool.query(`
			SELECT policy -> 'sessionExpiresInSeconds' AS lifetime
			FROM public."allauthAuthConfiguration" WHERE id = 'platform'
		`);
		const lifetime = rows.length ? rows[0].lifetime : lifetimePolicy.defaultSeconds;
		const validLifetime = Number.isInteger(lifetime) &&
			lifetime >= lifetimePolicy.minimumSeconds && lifetime <= lifetimePolicy.maximumSeconds;
		logger.info(JSON.stringify({
			event: "allauth.deployment.auth-inventory",
			platform: { writer: inventory.platform.writer, revision: inventory.platform.revision },
			projectWriters,
			unavailableProjects: projectWriters.production.unavailable + projectWriters.development.unavailable,
			unmatchedSelections: inventory.unmatchedSelections.length,
			platformDeviceSessionLifetimeSeconds: validLifetime ? lifetime : null,
		}));
	} catch {
		logger.warn('{"event":"allauth.deployment.auth-inventory","status":"unavailable"}');
	} finally {
		if (!database) await pool.end();
	}
}
