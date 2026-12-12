import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import type { createProjectEngineStore } from "../projects/owned-project-engine-store";
import type { ManagedOptions } from "./phone";
import { approveVerification, providerReadiness } from "./providers";
import { readServicePolicy } from "./storage";

/** Project-only settings and signed browser challenge bindings from the owning issuer. */
export type PhoneAccess = {
	phoneSignUp: boolean;
	smsSecondFactor: boolean;
	signupNonce: string | null;
	taskBinding: string | null;
	writeSignup(headers: Headers, value: string): void;
};
type Service = ManagedOptions & {
	store: ReturnType<typeof createProjectEngineStore>;
};
type Proof = { id: string; code: string };
type Purpose = "sign-up" | "second-factor";

/** Keep nonce cookies private to the original browser. Persist only their digests. */
export function phoneBinding(token: string | null) {
	return token && /^[\w-]{43}$/.test(token)
		? createHash("sha256").update(token).digest("hex")
		: null;
}

/** Validate origin, realm, purpose and browser binding before spending a provider attempt. */
export async function checkBoundSms(
	service: Service,
	purpose: Purpose,
	origin: string | null,
	binding: string | null,
	proof: Proof,
) {
	if (!origin || !binding || !providerReadiness(service.env).sms) return null;
	const { scope, store } = service;
	const challenge = await store.transaction(async (tx) => {
		const { policy, version } = await readServicePolicy(tx, scope.realmId);
		if (!policy.sms) return null;
		return (
			await tx.query<{ sid: string; version: number }>(
				`UPDATE "allauthPhoneProof" AS proof SET attempts=attempts+1
			WHERE id=$1 AND purpose=$2 AND binding=$3 AND origin=$4 AND version=$5 AND attempts<5 AND "confirmedAt" IS NULL AND "expiresAt">clock_timestamp()
			AND (purpose='sign-up' OR EXISTS(SELECT 1 FROM "allauthSessionTask" task WHERE task.digest=proof.binding
				AND task.origin=proof.origin AND task."userId"=proof."userId" AND task."smsDigest"=proof.digest
				AND NOT task."smsVerified" AND task."expiresAt">clock_timestamp()))
			RETURNING sid,version`,
				[proof.id, purpose, binding, origin, version],
			)
		).rows[0];
	});
	// No transaction is held across provider network I/O.
	if (
		!challenge ||
		!(await approveVerification(service.env, challenge.sid, proof.code))
	)
		return null;
	return async (tx: PoolClient, userId?: string, digest?: string) => {
		const { policy, version } = await readServicePolicy(
			tx,
			scope.realmId,
			true,
		);
		if (!policy.sms || version !== challenge.version) return false;
		const params = [proof.id, binding, origin, version, challenge.sid];
		const live = `id=$1 AND binding=$2 AND origin=$3 AND version=$4 AND sid=$5 AND "confirmedAt" IS NULL AND "expiresAt">clock_timestamp()`;
		const used =
			purpose === "second-factor"
				? await tx.query(
						`DELETE FROM "allauthPhoneProof" WHERE ${live} AND purpose='second-factor' AND "userId"=$6 AND digest=$7`,
						[...params, userId, digest],
					)
				: await tx.query(
						`UPDATE "allauthPhoneProof" SET "confirmedAt"=clock_timestamp(),"expiresAt"=clock_timestamp()+interval '10 minutes'
				WHERE ${live} AND purpose='sign-up' AND "userId" IS NULL`,
						params,
					);
		return used.rowCount === 1;
	};
}

/** Consume both proofs in the email-code registration transaction, exclusively for a newly inserted user. */
export async function linkSignupPhone(
	tx: PoolClient,
	service: Service,
	input: { id: string; binding: string; origin: string; userId: string },
) {
	const { policy, version } = await readServicePolicy(
		tx,
		service.scope.realmId,
		true,
	);
	if (!policy.sms || !providerReadiness(service.env).sms) return false;
	const result = await tx.query(
		`WITH proof AS (
		DELETE FROM "allauthPhoneProof" WHERE id=$1 AND binding=$2 AND origin=$3 AND version=$4 AND purpose='sign-up'
		AND "userId" IS NULL AND "confirmedAt" IS NOT NULL AND "expiresAt">clock_timestamp() RETURNING digest,suffix
	) INSERT INTO "allauthPhone" ("userId",digest,suffix) SELECT $5,digest,suffix FROM proof ON CONFLICT DO NOTHING`,
		[input.id, input.binding, input.origin, version, input.userId],
	);
	if (result.rowCount !== 1) return false;
	await service.store.recordEvent(tx, {
		type: "auth.phone-verified",
		outcome: "success",
		userId: input.userId,
		actorId: input.userId,
		metadata: { path: "/sign-up/phone-number" },
	});
	return true;
}
