import { readFile, stat } from "node:fs/promises";
import { isAbsolute } from "node:path";
import type { CityResponse } from "mmdb-lib";
import { Reader } from "mmdb-lib";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import { canonicalIP } from "../control/security-policy";
import { recordOwnedProjectEvent } from "../projects/owned-project-engine-store";
import { readServicePolicy } from "./storage";

const location = z.object({
	latitude: z.number().min(-90).max(90),
	longitude: z.number().min(-180).max(180),
	accuracy_radius: z.number().int().min(0).max(200),
});
type Position = { latitude: number; longitude: number; radius: number };
type CityReader = Reader<CityResponse>;
let current:
	| { path: string; until: number; ready: Promise<CityReader | null> }
	| undefined;

async function load(path: string) {
	try {
		const file = await stat(path);
		if (!file.isFile() || file.size > 256 * 1024 * 1024) return null;
		const reader = new Reader<CityResponse>(await readFile(path));
		return /^(GeoIP2|GeoLite2)-City$/.test(reader.metadata.databaseType)
			? reader
			: null;
	} catch {
		return null;
	}
}

function cityDatabase(env: AuthEnvironment) {
	const path = setting(env, "ALLAUTH_GEOIP_DATABASE").trim();
	if (!isAbsolute(path)) return null;
	// One shared load per service instance. A replaced database takes effect
	// without restarting the service and a failed read cannot poison the cache.
	if (!current || current.path !== path || current.until <= Date.now()) {
		current = { path, until: Date.now() + 300_000, ready: load(path) };
	}
	return current.ready;
}

/** Only report availability for a readable, supported local City database. */
export async function travelConfigured(env: AuthEnvironment) {
	return Boolean(await cityDatabase(env));
}

/** Resolve only the network country from the operator's local database. */
export async function registrationCountry(env: AuthEnvironment, ip: string) {
	try {
		const address = canonicalIP(ip);
		if (!address) return null;
		const city = await cityDatabase(env);
		return city?.get(address)?.country?.iso_code ?? null;
	} catch {
		return null;
	}
}

/** Discard precise positions, place names and low-confidence fixes before storage. */
export function coarseLocation(value: unknown): Position | null {
	const result = location.safeParse(value);
	if (!result.success) return null;
	return {
		latitude: Math.round(result.data.latitude),
		longitude: Math.round(result.data.longitude),
		radius: result.data.accuracy_radius,
	};
}

/** Conservative distance floor accounts for both lookup radii and rounding to whole degrees. */
export function impossibleTravel(
	from: Position,
	to: Position,
	elapsedMs: number,
) {
	if (!Number.isFinite(elapsedMs) || elapsedMs < 0 || elapsedMs >= 86_400_000)
		return false;
	const rad = Math.PI / 180;
	const haversine =
		Math.sin(((to.latitude - from.latitude) * rad) / 2) ** 2 +
		Math.cos(from.latitude * rad) *
			Math.cos(to.latitude * rad) *
			Math.sin(((to.longitude - from.longitude) * rad) / 2) ** 2;
	const distance = 12_742 * Math.asin(Math.sqrt(Math.min(1, haversine)));
	const minimum = distance - from.radius - to.radius - 160;
	return minimum > 500 && minimum > (elapsedMs / 3_600_000) * 1_000;
}

async function observe(
	client: PoolClient,
	realmId: string,
	userId: string,
	ip: string,
	env: AuthEnvironment,
) {
	const { policy, version } = await readServicePolicy(client, realmId, true);
	if (!policy.travel) return;
	const reader = await cityDatabase(env);
	const point = coarseLocation(reader?.get(ip)?.location);
	if (!point) return;
	const {
		rows: [prior],
	} = await client.query<Position & { elapsed: number }>(
		`SELECT latitude, longitude, radius,
		 (EXTRACT(epoch FROM (statement_timestamp()-"observedAt")) * 1000)::float8 AS elapsed
		 FROM "allauthTravel" WHERE "userId"=$1 AND version=$2 FOR UPDATE`,
		[userId, version],
	);
	await client.query(
		`INSERT INTO "allauthTravel" ("userId", latitude, longitude, radius, version) VALUES ($1,$2,$3,$4,$5)
		 ON CONFLICT ("userId") DO UPDATE SET latitude=$2, longitude=$3, radius=$4, version=$5,
		 "observedAt"=statement_timestamp()`,
		[userId, point.latitude, point.longitude, point.radius, version],
	);
	if (prior && impossibleTravel(prior, point, prior.elapsed)) {
		await recordOwnedProjectEvent(client, {
			type: "security.impossible-travel",
			outcome: "success",
			userId,
			metadata: { signal: "impossible-travel", monitor: true },
		});
	}
}

/** Observe only completed primary sign-ins inside their realm transaction. A failed
 * lookup or monitor write cannot veto the sign-in or leave a partial observation. */
export async function observeSignInTravel(
	client: PoolClient,
	env: AuthEnvironment,
	realmId: string,
	userId: string,
	trustedIP: string | null,
) {
	const ip = canonicalIP(trustedIP);
	if (!ip || !setting(env, "ALLAUTH_GEOIP_DATABASE").trim()) return;
	await client.query("SAVEPOINT allauth_travel");
	try {
		await observe(client, realmId, userId, ip, env);
	} catch {
		await client.query("ROLLBACK TO SAVEPOINT allauth_travel");
	} finally {
		await client.query("RELEASE SAVEPOINT allauth_travel");
	}
}
