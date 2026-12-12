import {
	createHmac,
	randomInt,
	randomUUID,
	timingSafeEqual,
} from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthPolicy } from "../auth-policy/policy";
import { authPolicySchema } from "../auth-policy/policy";
import {
	registrationAddressAllowed,
	registrationEmail,
} from "../auth-policy/registration";
import {
	accountLinkError,
	accountLinkJson,
} from "./owned-project-account-links";
import type {
	createProjectEngineStore,
	ProjectSession,
	ProjectUser,
} from "./owned-project-engine-store";
import {
	afterOwnedProjectCommit,
	checkpointOwnedProjectWrites,
} from "./owned-project-engine-store";
import { invalidateProjectMailboxProofs } from "./owned-project-mailbox-proofs";
import { admitOwnedProjectNativeRoute } from "./owned-project-native-admission";
import { permittedRegistrationLocation } from "./registration";

const requestSchema = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("add"), email: registrationEmail }),
	z.strictObject({ action: z.literal("promote"), id: z.uuid() }),
	z.strictObject({ action: z.literal("remove"), id: z.uuid() }),
]);
const codeSchema = z.string().regex(/^\d{6}$/);
const proofSchema = z.strictObject({
	requestId: z.uuid(),
	code: codeSchema,
	primaryCode: codeSchema.optional(),
});
type Action = z.infer<typeof requestSchema>["action"];
interface Address {
	id: string;
	email: string;
	verifiedAt: Date;
}
interface Challenge {
	id: string;
	action: Action;
	addressId: string | null;
	email: string;
	primaryEmail: string;
	proof: string;
}
export type ProfileMail = {
	to: string;
	code: string;
	purpose: "add" | "remove" | "promote" | "confirm";
};
type Options = {
	store: ReturnType<typeof createProjectEngineStore>;
	realmId: string;
	secret: string;
	reserved: (email: string) => boolean;
	deliver: (mail: ProfileMail) => void;
};
type Principal = { session: ProjectSession; user: ProjectUser; token: string };

const denied = () =>
	accountLinkError(
		403,
		"FORBIDDEN",
		"This account cannot manage additional addresses.",
	);
const invalid = () =>
	accountLinkError(400, "INVALID_CODE", "Check the code or request a new one.");
const unavailable = () =>
	accountLinkError(
		409,
		"UNAVAILABLE",
		"This email change is unavailable. Review the address and try again.",
	);
const maximum = 4;
const path = "/profile/emails";
const mailbox = "sha256(convert_to($1::text,'UTF8'))";

function allowed(
	policy: AuthPolicy,
	email: string,
	reserved: Options["reserved"],
) {
	return (
		!reserved(email) &&
		registrationEmail.safeParse(email).success &&
		!email.endsWith(".invalid") &&
		(!policy.registration ||
			registrationAddressAllowed(policy.registration, email))
	);
}

async function promotable(
	client: PoolClient,
	user: ProjectUser,
	policy: AuthPolicy,
	reserved: Options["reserved"],
) {
	if (
		!policy.emailAndPasswordEnabled ||
		!policy.signUpEnabled ||
		(policy.registration && policy.registration.mode !== "open") ||
		user.email !== user.email.toLowerCase() ||
		!allowed(policy, user.email, reserved)
	)
		return false;
	const credentials = await client.query<{ local: boolean }>(
		`SELECT ("providerId"='credential' AND "accountId"=$1 AND nullif(password,'') IS NOT NULL) AS local
		FROM account WHERE "userId"=$1 FOR SHARE`,
		[user.id],
	);
	if (credentials.rows.length !== 1 || !credentials.rows[0]?.local)
		return false;
	const conflict = await client.query(
		`SELECT 1 FROM member m WHERE m."userId"=$1 AND (
		EXISTS(SELECT 1 FROM "ssoProvider" s WHERE s."organizationId"=m."organizationId") OR
		EXISTS(SELECT 1 FROM "allauthManagedOrganization" a WHERE a."organizationId"=m."organizationId"))`,
		[user.id],
	);
	return !conflict.rowCount;
}

async function claim(client: PoolClient, email: string, userId: string) {
	return !!(
		await client.query(
			`INSERT INTO "allauthProfileEmail" (mailbox,id,"userId",email,"verifiedAt")
		VALUES (${mailbox},$2,$3,$1,clock_timestamp()) ON CONFLICT (mailbox) DO NOTHING RETURNING id`,
			[email, randomUUID(), userId],
		)
	).rowCount;
}

async function clearAddressProofs(client: PoolClient, email: string) {
	// Sign-in and recovery OTPs use the mailbox as their identifier. Magic links store
	// their exact recipient in the native JSON proof. Neither follows an address swap.
	await client.query(
		`DELETE FROM verification WHERE identifier=ANY($1::text[]) OR
		(starts_with(identifier,'magic-link:') AND starts_with(value,$2))`,
		[
			["email-verification", "sign-in", "forget-password", "change-email"].map(
				(kind) => kind + "-otp-" + email,
			),
			JSON.stringify({ type: "magic-link", email }).slice(0, -1),
		],
	);
}

/** Keep profile contacts private. Only a two-mailbox promotion changes the login identity. */
export function createProfileEmails(options: Options) {
	const { store, reserved } = options;
	const hmac = (fields: unknown[]) =>
		createHmac("sha256", options.secret)
			.update(JSON.stringify(["profile-emails-v1", options.realmId, ...fields]))
			.digest("hex");
	const code = () => String(randomInt(1_000_000)).padStart(6, "0");

	return async function execute(
		client: PoolClient,
		current: Principal,
		operation: "list" | "request" | "verify",
		input: unknown,
		location?: {
			ip: string | null;
			country: (ip: string) => Promise<string | null>;
		},
	) {
		const row = (
			await client.query<{ policy: unknown; version: number }>(
				'SELECT policy,version FROM public."allauthAuthConfiguration" WHERE id=$1 FOR SHARE',
				[options.realmId],
			)
		).rows[0];
		const policy = row && authPolicySchema.parse(row.policy);
		if (
			!policy?.accountSecurity?.profileEmails ||
			!policy.requireEmailVerification
		)
			return denied();
		const user = await store.lockUser(client, current.user.id);
		if (
			!user ||
			!user.emailVerified ||
			user.isAnonymous ||
			user.banned ||
			user.directoryManaged ||
			user.directoryDisabled ||
			(policy.mfaMode === "required" && !user.twoFactorEnabled) ||
			user.email !== current.user.email ||
			!(await store.lockSession(client, current.token, user.id, false))
		)
			return denied();
		const sessionId = current.session.id;
		const fresh = Math.min(
			policy.accountSecurity.reverificationSeconds ?? 900,
			900,
		);
		if (
			operation !== "list" &&
			!(
				await client.query(
					`SELECT 1 FROM session s WHERE s.id=$1 AND s.token=$2 AND s."userId"=$3
			AND s."expiresAt">clock_timestamp() AND s."createdAt" BETWEEN clock_timestamp()-$4::int*interval '1 second' AND clock_timestamp()
			AND NOT EXISTS (SELECT 1 FROM verification WHERE id=$5 AND "expiresAt">clock_timestamp())`,
					[
						sessionId,
						current.token,
						user.id,
						fresh,
						"allauth-account-deletion:" + user.id,
					],
				)
			).rowCount
		)
			return accountLinkError(
				403,
				"REVERIFICATION_REQUIRED",
				"Sign in again before changing email addresses.",
			);
		const addresses = async () =>
			(
				await client.query<Address>(
					'SELECT id,email,"verifiedAt" FROM "allauthProfileEmail" WHERE "userId"=$1 ORDER BY "verifiedAt",id FOR UPDATE',
					[user.id],
				)
			).rows;
		const canPromoteHere =
			!policy.registration ||
			(await permittedRegistrationLocation(
				client,
				policy.registration,
				location?.ip,
				location?.country,
			));
		const list = async (primary = user.email) =>
			accountLinkJson({
				primary,
				addresses: await addresses(),
				canPromote:
					canPromoteHere &&
					(await promotable(
						client,
						{ ...user, email: primary },
						policy,
						reserved,
					)),
			});
		if (operation === "list") return list();
		const sign = (
			proof: Omit<Challenge, "proof">,
			code: string,
			primaryCode?: string,
		) =>
			hmac([
				row.version,
				user.id,
				sessionId,
				proof.id,
				proof.action,
				proof.addressId,
				proof.email,
				proof.primaryEmail,
				code,
				primaryCode ?? null,
			]);
		const clear = async () =>
			client.query(
				'DELETE FROM "allauthProfileEmailChallenge" WHERE "userId"=$1',
				[user.id],
			);
		const linked = await addresses();
		if (operation === "request") {
			const parsed = requestSchema.safeParse(input);
			if (!parsed.success)
				return accountLinkError(
					400,
					"INVALID_BODY",
					"Choose a valid email address or action.",
				);
			const action = parsed.data;
			const target =
				action.action === "add"
					? null
					: linked.find((item) => item.id === action.id);
			const email = action.action === "add" ? action.email : target?.email;
			if (
				!email ||
				(action.action === "add" && linked.length >= maximum) ||
				(action.action === "promote" &&
					(!canPromoteHere ||
						!(await promotable(client, user, policy, reserved))))
			)
				return unavailable();
			for (const key of [
				["owner", user.id],
				["mailbox", email],
			]) {
				const limit = await admitOwnedProjectNativeRoute(
					client,
					null,
					path + "/" + hmac(key),
					{ max: 6, windowMs: 900_000 },
				);
				if (limit) return limit;
			}
			await clear();
			const id = randomUUID();
			const result = accountLinkJson({ requestId: id });
			// Never reveal another user's primary address, alias or outstanding invitation.
			if (
				action.action !== "remove" &&
				(!allowed(policy, email, reserved) ||
					(
						await client.query(
							`SELECT 1 FROM "allauthRegistration" WHERE email=$1 AND status IN ('invited','approved','waiting') AND "expiresAt">clock_timestamp()`,
							[email],
						)
					).rowCount)
			)
				return result;
			if (
				action.action === "add" &&
				(
					await client.query(
						`SELECT 1 FROM "allauthProfileEmail" WHERE mailbox=${mailbox}`,
						[email],
					)
				).rowCount
			)
				return result;
			const proof = {
				id,
				action: action.action,
				addressId: target?.id ?? null,
				email,
				primaryEmail: user.email,
			};
			const nextCode = code();
			let primaryCode = action.action === "promote" ? code() : undefined;
			while (primaryCode === nextCode) primaryCode = code();
			await client.query(
				`INSERT INTO "allauthProfileEmailChallenge" ("userId","sessionId",id,action,"addressId",email,"primaryEmail",proof,"expiresAt")
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+interval '10 minutes')`,
				[
					user.id,
					sessionId,
					id,
					action.action,
					proof.addressId,
					email,
					user.email,
					sign(proof, nextCode, primaryCode),
				],
			);
			afterOwnedProjectCommit(client, () => {
				options.deliver({
					to: action.action === "remove" ? user.email : email,
					purpose: action.action,
					code: nextCode,
				});
				if (primaryCode)
					options.deliver({
						to: user.email,
						purpose: "confirm",
						code: primaryCode,
					});
			});
			return result;
		}
		const parsed = proofSchema.safeParse(input);
		if (!parsed.success) return invalid();
		const challenge = (
			await client.query<Challenge>(
				`SELECT id,action,"addressId",email,"primaryEmail",proof FROM "allauthProfileEmailChallenge"
			 WHERE "userId"=$1 AND "sessionId"=$2 AND id=$3 AND attempts<5 AND "expiresAt">clock_timestamp() FOR UPDATE`,
				[user.id, sessionId, parsed.data.requestId],
			)
		).rows[0];
		if (!challenge || challenge.primaryEmail !== user.email) return invalid();
		const encode = new TextEncoder();
		const actual = sign(challenge, parsed.data.code, parsed.data.primaryCode);
		if (
			actual.length !== challenge.proof.length ||
			!timingSafeEqual(encode.encode(actual), encode.encode(challenge.proof))
		) {
			await client.query(
				'UPDATE "allauthProfileEmailChallenge" SET attempts=attempts+1 WHERE id=$1',
				[challenge.id],
			);
			return invalid();
		}
		await clear();
		const { action, email, addressId } = challenge;
		if (
			action !== "remove" &&
			(!allowed(policy, email, reserved) ||
				(
					await client.query(
						`SELECT 1 FROM "allauthRegistration" WHERE email=$1 AND status IN ('invited','approved','waiting') AND "expiresAt">clock_timestamp()`,
						[email],
					)
				).rowCount)
		)
			return unavailable();
		if (action === "add") {
			if (linked.length >= maximum || !(await claim(client, email, user.id)))
				return unavailable();
		} else {
			if (!linked.some((item) => item.id === addressId && item.email === email))
				return unavailable();
			if (
				action === "promote" &&
				(!canPromoteHere || !(await promotable(client, user, policy, reserved)))
			)
				return unavailable();
			const rollback = await checkpointOwnedProjectWrites(client);
			await client.query(
				'DELETE FROM "allauthProfileEmail" WHERE id=$1 AND "userId"=$2',
				[addressId, user.id],
			);
			if (action === "promote") {
				await client.query(
					'UPDATE "user" SET email=$1,"emailVerified"=true,"updatedAt"=clock_timestamp() WHERE id=$2',
					[email, user.id],
				);
				if (!(await claim(client, user.email, user.id))) {
					await rollback();
					return unavailable();
				}
				await invalidateProjectMailboxProofs(client, user.id);
				await clearAddressProofs(client, user.email);
				await store.record(
					client,
					"user.updated",
					"success",
					path,
					user.id,
					user.id,
				);
			}
		}
		await clearAddressProofs(client, email);
		await store.record(
			client,
			"user.profile-email." + action,
			"success",
			path,
			user.id,
			user.id,
		);
		return list(action === "promote" ? email : user.email);
	};
}
