import { createHmac, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { RegistrationPolicy } from "../auth-policy/registration";
import {
	registrationAddressAllowed,
	registrationCountryCode,
	registrationEmail,
} from "../auth-policy/registration";
import { canonicalIP } from "../control/security-policy";
import { readLegacySessionCookie } from "./legacy-session-cookie";

const age = 15 * 60;
const receipt = z.tuple([z.uuid(), z.number().int().positive()]);
const accept = z.strictObject({
	accepted: z.literal(true),
	version: z.string(),
	url: z.string(),
});
const join = z.strictObject({ email: registrationEmail });
const reply = (body: object, status: number, cookie?: string) =>
	Response.json(body, {
		status,
		headers: {
			"cache-control": "no-store",
			...(cookie ? { "set-cookie": cookie } : {}),
		},
	});

/** Apply live registration rules to new accounts and promotion of a new sign-in address. */
export async function permittedRegistrationLocation(
	client: PoolClient,
	policy: RegistrationPolicy,
	ipAddress: string | null | undefined,
	country?: (ip: string) => Promise<string | null>,
) {
	const { blockedNetworks, blockedCountries } = policy;
	if (!blockedNetworks?.length && !blockedCountries?.length) return true;
	const ip = canonicalIP(ipAddress);
	if (!ip) return false;
	if (blockedNetworks?.length) {
		const check = await client.query<{ blocked: boolean }>(
			"SELECT $1::inet <<= ANY($2::inet[]) AS blocked",
			[ip, blockedNetworks],
		);
		if (check.rows[0]?.blocked !== false) return false;
	}
	if (!blockedCountries?.length) return true;
	const code = registrationCountryCode.safeParse(await country?.(ip));
	return code.success && !blockedCountries.includes(code.data);
}

/** Bind admission decisions to account insertion, including all provider callbacks. */
export function createProjectRegistration(options: {
	policy: RegistrationPolicy;
	projectId?: string;
	prefix: string;
	signingSecret: string;
	secure: boolean;
	trustedIP?: (request: Request) => string | null;
	country?: (ip: string) => Promise<string | null>;
}) {
	const { policy, prefix, signingSecret, projectId, secure } = options;
	const name = prefix + "registration";
	const terms = policy.terms;
	const key = createHmac("sha256", signingSecret)
		.update(
			JSON.stringify([
				"registration-receipt",
				prefix,
				projectId,
				terms?.version,
				terms?.url,
			]),
		)
		.digest("hex");

	function acceptTerms(input: unknown) {
		const parsed = accept.safeParse(input);
		if (
			!terms ||
			!parsed.success ||
			terms.version !== parsed.data.version ||
			terms.url !== parsed.data.url
		)
			return reply(
				{ message: "Review the current terms before continuing." },
				400,
			);
		const value = JSON.stringify([randomUUID(), Date.now()]);
		const signature = createHmac("sha256", key).update(value).digest("base64");
		const attributes = secure ? "SameSite=None; Secure" : "SameSite=Lax";
		const cookie = `${name}=${encodeURIComponent(value + "." + signature)}; Path=/; HttpOnly; Max-Age=${age}; ${attributes}`;
		return reply({ accepted: true }, 200, cookie);
	}

	function readReceipt(request: Request) {
		const value = readLegacySessionCookie(request.headers, name, key);
		if (!value || value.length > 100) return null;
		const proof = receipt.safeParse(JSON.parse(value));
		if (!proof.success) return null;
		const [id, time] = proof.data;
		const elapsed = Date.now() - time;
		return elapsed >= 0 && elapsed <= age * 1000
			? { id, acceptedAt: new Date(time) }
			: null;
	}

	async function current(client: PoolClient) {
		// Project runtimes are versioned per request. Take a final read lock for
		// long-running sign-ups and callbacks that straddle a policy update.
		if (!projectId) return true;
		const result = await client.query(
			`SELECT 1 FROM public."allauthAuthConfiguration" WHERE id=$1
			 AND policy->'registration'=$2::jsonb AND policy->>'signUpEnabled'='true' FOR SHARE`,
			[projectId, JSON.stringify(policy)],
		);
		return result.rowCount === 1;
	}

	function permittedLocation(client: PoolClient, request?: Request) {
		return permittedRegistrationLocation(
			client,
			policy,
			request && options.trustedIP?.(request),
			options.country,
		);
	}

	async function requestAccess(
		client: PoolClient,
		input: unknown,
		request?: Request,
	) {
		const result = join.safeParse(input);
		if (!result.success || policy.mode !== "waitlist")
			return reply({ message: "Supply a valid email address." }, 400);
		const { email } = result.data;
		if (
			registrationAddressAllowed(policy, email) &&
			(await permittedLocation(client, request)) &&
			(await current(client))
		) {
			await client.query(
				`INSERT INTO "allauthRegistration" AS r (id,email,status,"expiresAt")
				 SELECT $1,$2,'waiting',now()+interval '90 days'
				 WHERE NOT EXISTS (SELECT 1 FROM "user" WHERE email=$2)
				 ON CONFLICT (email) DO UPDATE SET id=EXCLUDED.id,status='waiting',
				 "expiresAt"=EXCLUDED."expiresAt","actorId"=null,version=1,"createdAt"=now(),"updatedAt"=now()
				 WHERE r."expiresAt" <= now()`,
				[randomUUID(), email],
			);
		}
		// Never reveal membership, deny rules, existing invitations or review outcomes.
		return reply({ received: true }, 202);
	}

	async function reserve(
		client: PoolClient,
		request: Request,
		address: string,
	) {
		const email = address.toLowerCase();
		if (
			!registrationAddressAllowed(policy, email) ||
			!(await permittedLocation(client, request)) ||
			!(await current(client))
		)
			return null;
		const accepted = readReceipt(request);
		if (terms && !accepted) return null;
		if (terms && accepted) {
			await client.query(
				"SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
				[name + ":" + accepted.id],
			);
			const used = await client.query(
				'SELECT 1 FROM "allauthRegistrationAcceptance" WHERE "receiptId"=$1',
				[accepted.id],
			);
			if (used.rowCount) return null;
		}
		if (policy.mode !== "open") {
			const granted = await client.query(
				`SELECT 1 FROM "allauthRegistration" WHERE email=$1 AND
				 (status='invited' OR (status='approved' AND $2::boolean))
				 AND "expiresAt" > clock_timestamp() FOR UPDATE`,
				[email, policy.mode === "waitlist"],
			);
			if (granted.rowCount !== 1) return null;
		}
		// Run only for the winning INSERT in this same transaction. A failed
		// sign-in or conflict must never burn someone else's invitation.
		return async (userId: string) => {
			if (policy.mode !== "open")
				await client.query(
					`UPDATE "allauthRegistration" SET status='used', version=version+1,
					 "updatedAt"=now(), "expiresAt"=now()+interval '30 days' WHERE email=$1`,
					[email],
				);
			if (terms && accepted)
				await client.query(
					`INSERT INTO "allauthRegistrationAcceptance" ("userId","termsVersion","termsUrl","acceptedAt","receiptId")
					 VALUES ($1,$2,$3,$4,$5)`,
					[userId, terms.version, terms.url, accepted.acceptedAt, accepted.id],
				);
		};
	}

	return {
		reserve,
		acceptTerms,
		requestAccess,
		publicSettings: { mode: policy.mode, ...(terms && { terms }) },
	};
}

export type ProjectRegistration = ReturnType<typeof createProjectRegistration>;
