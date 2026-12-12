import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { isHttpError } from "../http-error";
import type {
	createProjectEngineStore,
	ProjectSession,
	ProjectUser,
} from "../projects/owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "../projects/owned-project-native-admission";
import { recordDelivery } from "./delivery";
import type { PhoneAccess } from "./phone-proof";
import { checkBoundSms, phoneBinding } from "./phone-proof";
import {
	approveVerification,
	providerReadiness,
	sendVerification,
	verifyTurnstile,
} from "./providers";
import type { ServiceScope } from "./storage";
import { readServicePolicy, reserveService, serviceUsage } from "./storage";

export const phonePaths = new Set([
	"/phone-number/status",
	"/phone-number/remove",
	"/phone-number/send-otp",
	"/phone-number/verify",
	"/phone-number/confirm-sign-up",
	"/sign-in/phone-number",
]);

type Services = {
	store: ReturnType<typeof createProjectEngineStore>;
	env: AuthEnvironment;
	scope: ServiceScope;
};
export type ManagedOptions = Omit<Services, "store">;
type Browser = { token: string; user: ProjectUser; session: ProjectSession };
type PhoneRequest = Services & {
	access?: PhoneAccess;
	request: Request;
	path: string;
	body: unknown;
	signingSecret: string;
	trustedIP: string | null;
	current: (client: PoolClient) => Promise<Browser | null>;
	finish: (client: PoolClient, userId: string) => Promise<Response>;
};
const sendInput = z
	.object({
		phone: z.string().regex(/^\+[1-9]\d{7,14}$/),
		purpose: z.enum(["enroll", "sign-in", "sign-up", "second-factor"]),
	})
	.strict();
const proofInput = z
	.object({ id: z.string().uuid(), code: z.string().regex(/^\d{4,10}$/) })
	.strict();
const reply = (data: unknown, status = 200) =>
	Response.json(data, { status, headers: { "cache-control": "no-store" } });
const unavailable = () =>
	reply(
		{ message: "This option is unavailable. Use another sign-in method." },
		403,
	);
const invalid = () =>
	reply({ message: "The code is invalid or has expired." }, 400);
const fresh = () =>
	reply(
		{ message: "Sign in again with your verified account to manage SMS." },
		403,
	);

async function reserve(
	{ store, env, scope }: Services,
	key: "sms" | "challenge",
	version: number,
) {
	try {
		await store.transaction((client) =>
			reserveService(client, env, scope, key, new Date(), version),
		);
		return null;
	} catch (error) {
		if (isHttpError(error)) return reply(error.body, error.statusCode);
		throw error;
	}
}

/** Run only after caller origin verification and native rate limits. Fail closed on missing provider settings. */
export async function checkChallenge(
	services: Services,
	request: Request,
	action: "register" | "sms",
) {
	const { store, env, scope } = services;
	const { policy, version } = await store.transaction((tx) =>
		readServicePolicy(tx, scope.realmId),
	);
	if (!policy.challenge) return null;
	const token = request.headers.get("x-allauth-challenge");
	const origin = request.headers.get("origin");
	const challenge = () =>
		reply(
			{
				code: "CHALLENGE_REQUIRED",
				message: "Complete the bot challenge and try again.",
			},
			403,
		);
	if (
		!origin ||
		!token ||
		token.length > 2048 ||
		!providerReadiness(env).challenge
	)
		return challenge();
	const denied = await reserve(services, "challenge", version);
	if (denied) return denied;
	return (await verifyTurnstile(env, token, new URL(origin).hostname, action))
		? null
		: challenge();
}

function eligible(user: ProjectUser | null): user is ProjectUser {
	return Boolean(
		user?.emailVerified &&
			!user.banned &&
			!user.directoryManaged &&
			!user.directoryDisabled &&
			!user.isAnonymous,
	);
}

async function recent(input: PhoneRequest, tx: PoolClient) {
	const browser = await input.current(tx);
	if (
		!browser ||
		!eligible(browser.user) ||
		browser.session.impersonatedBy ||
		Date.now() - Date.parse(browser.session.createdAt) > 10 * 60_000 ||
		!eligible(await input.store.lockUser(tx, browser.user.id)) ||
		!(await input.store.lockSession(tx, browser.token, browser.user.id, true))
	)
		return null;
	return browser;
}

async function send(input: PhoneRequest, origin: string, version: number) {
	const { store, env, scope, body, request, signingSecret } = input;
	const parsed = sendInput.safeParse(body);
	if (!parsed.success)
		return reply(
			{ message: "Enter a phone number with country code, starting with +." },
			400,
		);
	const { phone, purpose } = parsed.data;
	const access = input.access;
	const signup = purpose === "sign-up";
	const second = purpose === "second-factor";
	if (
		(signup && !access?.phoneSignUp) ||
		(second && (!access?.smsSecondFactor || !access.taskBinding)) ||
		(purpose === "sign-in" && access?.smsSecondFactor)
	)
		return unavailable();
	// Verify can reuse the same provider reference on a resend. Keep that
	// reference bound to the original browser without resetting its attempts.
	const nonce = signup
		? (access?.signupNonce ?? randomBytes(32).toString("base64url"))
		: null;
	const binding = nonce
		? phoneBinding(nonce)
		: second
			? access?.taskBinding
			: null;
	const result = () => {
		const response = reply({ id });
		if (nonce) access?.writeSignup(response.headers, nonce);
		return response;
	};
	const digestOf = (values: string[]) =>
		createHmac("sha256", signingSecret)
			.update(JSON.stringify(["allauth-phone-v1", scope.realmId, ...values]))
			.digest("hex");
	const digest = digestOf([phone]);
	const suffix = phone.slice(-4);
	const id = randomUUID();
	const target = await store.transaction(async (tx) => {
		// Check both budgets before identifying the recipient. The authoritative
		// reservation below still enforces the last slot under concurrency.
		const usage = await serviceUsage(tx, env, scope.workspaceId);
		if (
			!usage.sms.available ||
			(!usage.challenge.available &&
				(await readServicePolicy(tx, scope.realmId)).policy.challenge)
		)
			return reply(
				{ message: "Monthly limit reached. Use another sign-in method." },
				429,
			);
		const account = purpose === "enroll" ? await recent(input, tx) : null;
		if (!account && purpose === "enroll") return fresh();
		const limit = await admitOwnedProjectNativeRoute(
			tx,
			null,
			"sms/" + digest,
			{ max: 3, windowMs: 600_000 },
		);
		if (limit) return limit;
		const prior = (
			await tx.query<{ userId: string }>(
				'SELECT "userId" FROM "allauthPhone" WHERE digest=$1',
				[digest],
			)
		).rows[0];
		if (account)
			return prior
				? null
				: { userId: account.user.id, sessionId: account.session.id };
		if (signup) return prior ? null : { userId: null, sessionId: null };
		if (!prior || !eligible(await store.lockUser(tx, prior.userId)))
			return null;
		if (second) {
			const match = await tx.query(
				`SELECT 1 FROM "allauthSessionTask" WHERE digest=$1 AND "userId"=$2 AND origin=$3
				AND "smsDigest"=$4 AND NOT "smsVerified" AND "expiresAt">clock_timestamp()`,
				[binding, prior.userId, origin, digest],
			);
			if (!match.rowCount) return null;
		}
		return { userId: prior.userId, sessionId: null };
	});
	if (target instanceof Response) return target;
	const blocked = await checkChallenge(input, request, "sms");
	if (blocked) return blocked;
	// Don't create an identity, charge the workspace or disclose registration for an unknown number.
	if (!target) return result();
	const denied = await reserve(input, "sms", version);
	if (denied) return denied;
	const sid = await sendVerification(env, phone).catch(() => null);
	await store.transaction(async (tx) => {
		await recordDelivery(tx, {
			channel: "sms",
			provider: "twilio",
			recipient: "***" + suffix,
			status: sid ? "accepted" : "failed",
		});
		if (!sid) return;
		const { userId, sessionId } = target;
		const context = digestOf([
			userId ?? "",
			sessionId ?? "",
			digest,
			origin,
			String(version),
			...(binding ? [purpose, binding] : []),
		]);
		const reservation = await tx.query(
			`INSERT INTO public."allauthVerificationBinding" AS v (id,context,"expiresAt")
			VALUES ($1,$2,now()+interval '24 hours') ON CONFLICT (id) DO UPDATE SET "expiresAt"=EXCLUDED."expiresAt"
			WHERE v.context=EXCLUDED.context`,
			[createHash("sha256").update(sid).digest("hex"), context],
		);
		if (!reservation.rowCount) return;
		if (binding) {
			await tx.query(
				`DELETE FROM "allauthPhoneProof" WHERE id IN (SELECT id FROM "allauthPhoneProof" WHERE "expiresAt"<=clock_timestamp() LIMIT 50 FOR UPDATE SKIP LOCKED)`,
			);
			await tx.query(
				`INSERT INTO "allauthPhoneProof" AS active (id,purpose,"userId",binding,digest,suffix,sid,origin,version,"expiresAt")
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp()+interval '5 minutes')
				ON CONFLICT (purpose,binding) DO UPDATE SET id=EXCLUDED.id,sid=EXCLUDED.sid,version=EXCLUDED.version,
				digest=EXCLUDED.digest,suffix=EXCLUDED.suffix,origin=EXCLUDED.origin,"confirmedAt"=NULL,
				attempts=CASE WHEN active.sid=EXCLUDED.sid THEN active.attempts ELSE 0 END,"expiresAt"=EXCLUDED."expiresAt"`,
				[id, purpose, userId, binding, digest, suffix, sid, origin, version],
			);
			return;
		}
		await tx.query(
			`INSERT INTO "allauthPhoneChallenge" (id,"userId","sessionId",digest,suffix,sid,origin,version,"expiresAt")
			SELECT $1,id,$3,$4,$5,$6,$7,$8,now()+interval '5 minutes' FROM "user" WHERE id=$2
			ON CONFLICT ("userId",digest) DO UPDATE SET id=EXCLUDED.id,"sessionId"=EXCLUDED."sessionId",
				sid=EXCLUDED.sid,origin=EXCLUDED.origin,version=EXCLUDED.version,attempts=0,"expiresAt"=EXCLUDED."expiresAt"`,
			[id, userId, sessionId, digest, suffix, sid, origin, version],
		);
	});
	if (!sid && purpose === "enroll") return unavailable();
	return result();
}

async function verify(input: PhoneRequest, origin: string, version: number) {
	const { store, env, scope, path, body } = input;
	const parsed = proofInput.safeParse(body);
	if (!parsed.success) return invalid();
	const { id, code } = parsed.data;
	const enroll = path === "/phone-number/verify";
	type Proof = {
		sid: string;
		digest: string;
		suffix: string;
		userId: string;
		sessionId: string | null;
	};
	const pending = await store.transaction(async (tx) => {
		const browser = enroll ? await recent(input, tx) : null;
		if (enroll && !browser) return null;
		return (
			await tx.query<Proof>(
				`UPDATE "allauthPhoneChallenge" SET attempts=attempts+1
			WHERE id=$1 AND origin=$2 AND version=$3 AND "sessionId" IS NOT DISTINCT FROM $4::text
			AND "expiresAt">clock_timestamp() AND attempts<5 RETURNING *`,
				[id, origin, version, browser?.session.id ?? null],
			)
		).rows[0];
	});
	if (!pending || !(await approveVerification(env, pending.sid, code)))
		return invalid();
	// Do not hold any database locks during the network request. Recheck everything before consuming.
	return store.transaction(async (tx) => {
		const current = await readServicePolicy(tx, scope.realmId, true);
		if (current.version !== version || !current.policy.sms)
			return unavailable();
		const { userId, digest, suffix, sessionId } = pending;
		if (!eligible(await store.lockUser(tx, userId))) return invalid();
		if (enroll) {
			const browser = await recent(input, tx);
			if (browser?.user.id !== userId || browser.session.id !== sessionId)
				return invalid();
		}
		const used = await tx.query(
			'DELETE FROM "allauthPhoneChallenge" WHERE id=$1 AND "expiresAt">clock_timestamp()',
			[id],
		);
		if (!used.rowCount) return invalid();
		if (!enroll) {
			const match = await tx.query(
				'SELECT 1 FROM "allauthPhone" WHERE "userId"=$1 AND digest=$2 FOR UPDATE',
				[userId, digest],
			);
			return match.rowCount ? input.finish(tx, userId) : invalid();
		}
		const linked = await tx.query(
			'INSERT INTO "allauthPhone" ("userId",digest,suffix) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
			[userId, digest, suffix],
		);
		if (!linked.rowCount) return invalid();
		await store.recordEvent(tx, {
			type: "auth.phone-verified",
			outcome: "success",
			userId,
			actorId: userId,
		});
		return reply({ status: true });
	});
}

/** Shared platform and project routes. The caller authenticates the exact origin and limits body size. */
export async function handlePhone(input: PhoneRequest) {
	const { request, trustedIP, path, store, env, scope } = input;
	const origin = request.headers.get("origin");
	if (!origin || request.method !== "POST" || !phonePaths.has(path))
		return unavailable();
	const status = path === "/phone-number/status";
	const admission = await store.transaction((tx) =>
		admitOwnedProjectNativeRoute(tx, trustedIP, path, {
			max: status ? 120 : path === "/phone-number/send-otp" ? 10 : 30,
			windowMs: 60_000,
		}),
	);
	if (admission) return admission;
	const { policy, version } = await store.transaction((tx) =>
		readServicePolicy(tx, scope.realmId),
	);
	const ready = providerReadiness(env);
	if (path === "/sign-in/phone-number" && input.access?.smsSecondFactor)
		return unavailable();
	if (path === "/phone-number/confirm-sign-up") {
		const proof = proofInput.safeParse(input.body);
		if (!input.access?.phoneSignUp || !proof.success) return invalid();
		const consume = await checkBoundSms(
			input,
			"sign-up",
			origin,
			phoneBinding(input.access.signupNonce),
			proof.data,
		);
		if (!consume || !(await store.transaction((tx) => consume(tx))))
			return invalid();
		return reply({ verified: true });
	}
	if (status)
		return store.transaction(async (tx) => {
			const browser = await input.current(tx);
			const suffix =
				browser && !browser.session.impersonatedBy && eligible(browser.user)
					? (
							await tx.query<{ suffix: string }>(
								'SELECT suffix FROM "allauthPhone" WHERE "userId"=$1',
								[browser.user.id],
							)
						).rows[0]?.suffix
					: null;
			const usage =
				policy.sms || policy.challenge
					? await serviceUsage(tx, env, scope.workspaceId)
					: null;
			const sms =
				policy.sms &&
				ready.sms &&
				!!usage?.sms.available &&
				(!policy.challenge || (ready.challenge && usage.challenge.available));
			return reply({
				...(input.access?.smsSecondFactor && { smsSecondFactor: true }),
				...(input.access?.phoneSignUp && sms && { phoneSignUp: true }),
				sms,
				suffix: suffix ?? null,
				challenge: policy.challenge,
				siteKey:
					policy.challenge && usage?.challenge.available ? ready.siteKey : null,
			});
		});
	if (path === "/phone-number/remove")
		return store.transaction(async (tx) => {
			const account = await recent(input, tx);
			if (!account) return fresh();
			const userId = account.user.id;
			await tx.query('DELETE FROM "allauthPhoneChallenge" WHERE "userId"=$1', [
				userId,
			]);
			const removed = await tx.query(
				'DELETE FROM "allauthPhone" WHERE "userId"=$1',
				[userId],
			);
			if (removed.rowCount && input.access?.smsSecondFactor) {
				await tx.query(
					'DELETE FROM "allauthSessionTask" WHERE "userId"=$1 AND "smsDigest" IS NOT NULL',
					[userId],
				);
				await tx.query('DELETE FROM "allauthPhoneProof" WHERE "userId"=$1', [
					userId,
				]);
			}
			if (removed.rowCount)
				await store.recordEvent(tx, {
					type: "auth.phone-removed",
					outcome: "success",
					userId,
					actorId: userId,
				});
			return reply({ status: true });
		});
	if (!policy.sms || !ready.sms) return unavailable();
	return path === "/phone-number/send-otp"
		? send(input, origin, version)
		: verify(input, origin, version);
}
