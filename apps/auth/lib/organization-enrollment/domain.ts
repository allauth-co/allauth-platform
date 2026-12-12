import { randomBytes, randomUUID } from "node:crypto";
import { Resolver } from "node:dns/promises";
import type { PoolClient } from "pg";
import { httpError } from "../http-error";
import { projectSsoDomainNames } from "../projects/owned-project-sso-domain";

type Proof = {
	id: string;
	domain: string;
	challenge: string;
	verified: boolean;
	expiresAt: Date;
};
const dns = new Resolver({ timeout: 1800, tries: 1 });
const fields = 'id,domain,challenge,verified,"expiresAt"';
const present = (proof: Proof) => ({
	...proof,
	hostname: "_allauth-organization." + proof.domain,
	expiresAt: proof.expiresAt.toISOString(),
});

/** Return only challenges in this organization to its authorized administrator. */
export async function domainChallenges(db: PoolClient, organizationId: string) {
	const result = await db.query<Proof>(
		`SELECT ${fields} FROM "allauthEnrollmentProof" WHERE "organizationId"=$1 AND "expiresAt">clock_timestamp() ORDER BY domain`,
		[organizationId],
	);
	return result.rows.map(present);
}

/** Start a bounded challenge for the verified owner's exact email domain under the organization lock. */
export async function requestDomain(
	db: PoolClient,
	organizationId: string,
	domain: string,
) {
	if (
		domain.length > 220 ||
		projectSsoDomainNames(domain)?.[0] !== domain ||
		!/\.[a-z]{2,63}$/.test(domain) ||
		/\.(localhost|internal|local|invalid|arpa|onion|home|lan|corp|test)$/.test(
			domain,
		)
	)
		return null;
	await db.query(
		'DELETE FROM "allauthEnrollmentProof" WHERE "organizationId"=$1 AND "expiresAt"<=clock_timestamp()',
		[organizationId],
	);
	const entries = await domainChallenges(db, organizationId);
	const existing = entries.find((entry) => entry.domain === domain);
	if (existing) return existing;
	if (entries.length >= 8) return null;
	const result = await db.query<Proof>(
		`INSERT INTO "allauthEnrollmentProof"(id,"organizationId",domain,challenge,"expiresAt") VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 day') RETURNING ${fields}`,
		[
			randomUUID(),
			organizationId,
			domain,
			"allauth-domain=" + randomBytes(32).toString("hex"),
		],
	);
	return present(result.rows[0]!);
}

/** Resolve only an authorized challenge outside the management transaction. */
export async function checkDomain(
	record: { domain: string; challenge: string },
	lookup = (name: string) => dns.resolveTxt(name),
) {
	const matches = await lookup(
		"_allauth-organization." + record.domain + ".",
	).catch(() => []);
	if (!matches.some((parts) => parts.join("") === record.challenge))
		throw httpError("CONFLICT", {
			message:
				"The required DNS TXT record was not found. Check its value and try again.",
		});
}
