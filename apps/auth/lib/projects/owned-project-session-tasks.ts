import { createHash, randomBytes } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthPolicy } from "../auth-policy/policy";
import type { ManagedOptions } from "../managed/phone";
import { checkBoundSms } from "../managed/phone-proof";
import { credentialCookiePrefix } from "./credential-realm";
import type { LegacyMfaKeys } from "./legacy-mfa-record";
import { createOwnedRealmMfaEnrollment } from "./owned-mfa-enrollment";
import { projectPasswordResetRequired } from "./owned-password-reset";
import type {
	createProjectEngineStore,
	ProjectSession,
	ProjectUser,
} from "./owned-project-engine-store";
import { resumeAuthAttempt } from "./owned-project-engine-store";

const lifetime = 600;
const digest = (value: string) =>
	createHash("sha256").update(value).digest("hex");
type Store = ReturnType<typeof createProjectEngineStore>;
interface Task {
	authAttemptId?: string | null;
	digest: string;
	userId: string;
	origin: string;
	path: string;
	rememberMe: boolean;
	selectOrganization: boolean;
	organizationId: string | null;
	enrollMfa: boolean;
	smsDigest?: string | null;
	smsVerified?: boolean;
	factorDigest: string | null;
	attempts: number;
	expiresAt: Date;
}
const commands = {
	status: z.strictObject({
		offset: z.number().int().min(0).max(100000).optional(),
	}),
	"select-organization": z.strictObject({
		organizationId: z.string().min(1).max(160),
	}),
	"start-mfa": z.strictObject({ password: z.string().max(128).optional() }),
	"verify-mfa": z.strictObject({ code: z.string().regex(/^\d{6}$/) }),
	"verify-sms": z.strictObject({
		id: z.uuid(),
		code: z.string().regex(/^\d{4,10}$/),
	}),
	cancel: z.strictObject({}),
};
type Command = keyof typeof commands;

function reply(body: object, status = 200, headers = new Headers()) {
	headers.set("Cache-Control", "no-store");
	headers.set("Pragma", "no-cache");
	return Response.json(body, { status, headers });
}
const expired = () =>
	reply(
		{
			code: "SESSION_TASK_EXPIRED",
			message: "Start sign-in again to continue.",
		},
		401,
	);
const invalid = () =>
	reply(
		{
			code: "INVALID_SESSION_TASK",
			message: "Complete the current sign-in step first.",
		},
		400,
	);
const required = (task: "select-organization" | "enroll-mfa" | "verify-sms") =>
	({ sessionTaskRedirect: true, task }) as const;

/** A pending proof is an expiring, account-bound challenge. No session row exists until every step succeeds. */
export function createProjectSessionTasks(options: {
	project: { slug: string; schemaName: string };
	store: Store;
	policy: NonNullable<AuthPolicy["sessionTasks"]>;
	smsSecondFactor: boolean;
	services?: ManagedOptions;
	origin: string;
	secure: boolean;
	issuer: string;
	keys: LegacyMfaKeys;
	writeCookie(headers: Headers, value: string, age: number): void;
	clearPrimary(headers: Headers): void;
	readCookie(headers: Headers): string | null;
	readBody(request: Request): Promise<unknown>;
	admit(request: Request, operation: string): Promise<Response | null>;
	deny(
		client: PoolClient,
		request: Request,
		user: ProjectUser,
	): Promise<boolean>;
	auditContext(request: Request): { ipAddress?: string; userAgent?: string };
	finish(
		client: PoolClient,
		request: Request,
		user: ProjectUser,
		task: Task,
	): Promise<{ session: ProjectSession; user: object; headers: Headers }>;
}) {
	const { store, policy } = options;
	async function linkedPhone(client: PoolClient, user: ProjectUser) {
		if (
			!options.smsSecondFactor ||
			user.twoFactorEnabled ||
			user.directoryManaged
		)
			return null;
		return (
			(
				await client.query<{ digest: string; suffix: string }>(
					'SELECT digest,suffix FROM "allauthPhone" WHERE "userId"=$1 FOR SHARE',
					[user.id],
				)
			).rows[0] ?? null
		);
	}
	async function begin(
		client: PoolClient,
		user: ProjectUser,
		request: Request,
		rememberMe: boolean,
		path: string,
		callback?: string,
		phoneProved = false,
	) {
		if (user.isAnonymous) return null;
		const enroll = Boolean(
			policy.requireMfaEnrollment && !user.twoFactorEnabled,
		);
		const choose = Boolean(
			policy.selectOrganization &&
				(
					await client.query(
						'SELECT 1 FROM "member" WHERE "userId"=$1 LIMIT 1',
						[user.id],
					)
				).rowCount,
		);
		const phone = await linkedPhone(client, user);
		const sms = Boolean(phone && !phoneProved);
		if (!enroll && !choose && !sms) return null;
		if (!user.emailVerified)
			return reply(
				{
					code: "EMAIL_NOT_VERIFIED",
					message: "Verify your email to finish signing in.",
				},
				403,
			);
		const nonce = randomBytes(32).toString("base64url");
		const caller = callback
			? new URL(callback).origin
			: (request.headers.get("origin") ?? options.origin);
		await client.query(
			`DELETE FROM "allauthSessionTask" WHERE digest IN (SELECT digest FROM "allauthSessionTask" WHERE "expiresAt"<=statement_timestamp() LIMIT 50 FOR UPDATE SKIP LOCKED)`,
		);
		await client.query('DELETE FROM "allauthSessionTask" WHERE "userId"=$1', [
			user.id,
		]);
		await client.query(
			`INSERT INTO "allauthSessionTask"(digest,"userId",origin,path,"rememberMe","selectOrganization","enrollMfa","expiresAt")
			VALUES ($1,$2,$3,$4,$5,$6,$7,clock_timestamp()+$8::int*interval '1 second')`,
			[
				digest(nonce),
				user.id,
				caller,
				path,
				rememberMe,
				choose,
				enroll,
				lifetime,
			],
		);
		if (phone)
			await client.query(
				'UPDATE "allauthSessionTask" SET "smsDigest"=$2,"smsVerified"=$3 WHERE digest=$1',
				[digest(nonce), phone.digest, phoneProved],
			);
		const headers = new Headers();
		options.clearPrimary(headers);
		options.writeCookie(headers, nonce, lifetime);
		const next = required(
			sms ? "verify-sms" : choose ? "select-organization" : "enroll-mfa",
		);
		await store.recordEvent(client, {
			type: "auth.session-task-required",
			outcome: "success",
			userId: user.id,
			metadata: { path, action: next.task },
		});
		return reply(next, 200, headers);
	}

	async function organizations(
		client: PoolClient,
		userId: string,
		offset: number,
	) {
		const { rows } = await client.query<{ id: string; name: string }>(
			`SELECT o.id,o.name FROM "organization" o
			WHERE EXISTS(SELECT 1 FROM "member" m WHERE m."userId"=$1 AND m."organizationId"=o.id)
			ORDER BY o.name,o.id LIMIT 51 OFFSET $2`,
			[userId, offset],
		);
		return reply({
			...required("select-organization"),
			organizations: rows.slice(0, 50),
			hasMore: rows.length > 50,
		});
	}

	async function nextFactor(client: PoolClient, userId: string) {
		const credentials = await client.query(
			`SELECT 1 FROM "account" WHERE "userId"=$1 AND "providerId"='credential' AND NULLIF(password,'') IS NOT NULL`,
			[userId],
		);
		return reply({
			...required("enroll-mfa"),
			passwordRequired: Boolean(credentials.rowCount),
		});
	}

	async function dispatch(request: Request, path: string) {
		const name = path.slice("/session-tasks/".length);
		if (request.method !== "POST" || !Object.hasOwn(commands, name))
			return invalid();
		const operation = name as Command;
		const token = options.readCookie(request.headers);
		if (!token || !/^[\w-]{43}$/.test(token)) return expired();
		const admission = await options.admit(request, operation);
		if (admission) return admission;
		const input = commands[operation].safeParse(
			await options.readBody(request),
		);
		if (!input.success) return invalid();
		const key = digest(token);
		const caller = request.headers.get("origin");
		const consumeSms =
			operation === "verify-sms" && options.smsSecondFactor && options.services
				? await checkBoundSms(
						{ ...options.services, store },
						"second-factor",
						caller,
						key,
						commands["verify-sms"].parse(input.data),
					)
				: null;
		return store.transaction(async (client) => {
			const owner = await client.query<{ userId: string }>(
				`SELECT "userId" FROM "allauthSessionTask" WHERE digest=$1 AND origin=$2 AND "expiresAt">clock_timestamp()`,
				[key, caller],
			);
			if (!owner.rows[0]) return expired();
			const user = await store.lockUser(client, owner.rows[0].userId);
			if (
				!user ||
				user.isAnonymous ||
				user.banned ||
				user.directoryDisabled ||
				!user.emailVerified ||
				(await projectPasswordResetRequired(client, user.id))
			)
				return expired();
			const {
				rows: [task],
			} = await client.query<Task>(
				`SELECT * FROM "allauthSessionTask" WHERE digest=$1 AND "userId"=$2 AND origin=$3 AND "expiresAt">clock_timestamp() FOR UPDATE`,
				[key, user.id, caller],
			);
			if (!task) return expired();
			await resumeAuthAttempt(client, task.authAttemptId);
			const clear = async () => {
				await client.query('DELETE FROM "allauthSessionTask" WHERE digest=$1', [
					key,
				]);
			};
			if (operation === "cancel") {
				await clear();
				const headers = new Headers();
				options.writeCookie(headers, "", 0);
				return reply({ cancelled: true }, 200, headers);
			}
			if (await options.deny(client, request, user)) return expired();
			if (task.enrollMfa && user.twoFactorEnabled) return expired();
			if (
				policy.requireMfaEnrollment &&
				!user.twoFactorEnabled &&
				!task.enrollMfa
			)
				return expired();
			if (
				policy.selectOrganization &&
				!task.selectOrganization &&
				(
					await client.query(
						'SELECT 1 FROM "member" WHERE "userId"=$1 LIMIT 1',
						[user.id],
					)
				).rowCount
			)
				return expired();
			const choosing = task.selectOrganization && !task.organizationId;
			const phone = await linkedPhone(client, user);
			if ((task.smsDigest ?? null) !== (phone?.digest ?? null))
				return expired();
			const sms = phone && !task.smsVerified;
			if (sms) {
				if (operation === "status")
					return reply({ ...required("verify-sms"), suffix: phone.suffix });
				if (operation !== "verify-sms") return invalid();
				if (!consumeSms || !(await consumeSms(client, user.id, phone.digest)))
					return reply(
						{
							code: "INVALID_CODE",
							message: "The SMS code is invalid or expired.",
						},
						400,
					);
				await client.query(
					'UPDATE "allauthSessionTask" SET "smsVerified"=true WHERE digest=$1',
					[key],
				);
				await store.recordEvent(client, {
					type: "auth.sms-factor-verified",
					outcome: "success",
					userId: user.id,
					metadata: { path: task.path },
				});
				if (choosing) return organizations(client, user.id, 0);
				if (task.enrollMfa) return nextFactor(client, user.id);
			} else if (operation === "verify-sms") return invalid();
			if (operation === "status")
				return choosing
					? organizations(
							client,
							user.id,
							"offset" in input.data ? (input.data.offset ?? 0) : 0,
						)
					: nextFactor(client, user.id);
			if (choosing && operation !== "select-organization") return invalid();
			if (operation === "select-organization") {
				if (!choosing || !("organizationId" in input.data)) return invalid();
				task.organizationId = input.data.organizationId;
			}
			if (task.organizationId) {
				const membership = await client.query(
					`SELECT 1 FROM "member" m JOIN "organization" o ON m."organizationId"=o.id
					WHERE m."userId"=$1 AND o.id=$2 LIMIT 1 FOR SHARE OF m,o`,
					[user.id, task.organizationId],
				);
				if (!membership.rowCount)
					return reply(
						{
							code: "INVALID_MEMBERSHIP",
							message: "Choose a current membership or restart sign-in.",
						},
						403,
					);
			}
			if (
				!(
					await client.query(
						"SELECT 1 WHERE $1::timestamptz>clock_timestamp()",
						[task.expiresAt],
					)
				).rowCount
			)
				return expired();
			const issue = async (current: ProjectUser) => {
				await clear();
				const result = await options.finish(client, request, current, task);
				options.writeCookie(result.headers, "", 0);
				await store.recordEvent(client, {
					type: "auth.session-task-completed",
					outcome: "success",
					userId: current.id,
					organizationId: task.organizationId ?? undefined,
					metadata: { path: task.path },
				});
				return result;
			};
			if (operation === "select-organization" || operation === "verify-sms") {
				if (!task.enrollMfa) {
					const { session, user: profile, headers } = await issue(user);
					return reply({ session, user: profile }, 200, headers);
				}
				await client.query(
					'UPDATE "allauthSessionTask" SET "organizationId"=$2 WHERE digest=$1',
					[key, task.organizationId],
				);
				return nextFactor(client, user.id);
			}
			if (!task.enrollMfa) return invalid();
			if (task.attempts >= 8) {
				await clear();
				return expired();
			}
			await client.query(
				'UPDATE "allauthSessionTask" SET attempts=attempts+1 WHERE digest=$1',
				[key],
			);
			const enrollment = createOwnedRealmMfaEnrollment({
				schema: options.project.schemaName,
				cookiePrefix: credentialCookiePrefix(options.project),
				keys: options.keys,
				issuer: options.issuer,
				secureCookies: options.secure,
				mfaRequired: true,
				auditContext: options.auditContext,
				transaction: (work) => work(client),
				lockAuthority: async () => ({ user, session: { id: key } }),
				rotateSession: async () => {
					const current = await store.lockUser(client, user.id);
					if (!current?.twoFactorEnabled)
						throw new Error("Enrollment could not be confirmed.");
					const value = await issue(current);
					return { sessionId: value.session.id, value };
				},
			});
			const factor = async () => {
				const records = await client.query<{ secret: string }>(
					`SELECT secret FROM "twoFactor" WHERE "userId"=$1 AND verified=false FOR UPDATE`,
					[user.id],
				);
				return records.rows.length === 1
					? digest(records.rows[0].secret)
					: null;
			};
			if (operation === "start-mfa") {
				const result = await enrollment.enable(
					request,
					"password" in input.data ? { password: input.data.password } : {},
				);
				if (result.status === "rejected")
					return reply(
						{ code: result.code, message: result.message },
						result.httpStatus,
					);
				await client.query(
					'UPDATE "allauthSessionTask" SET "factorDigest"=$2 WHERE digest=$1',
					[key, await factor()],
				);
				return reply({
					totpURI: result.totpURI,
					backupCodes: result.backupCodes,
					method: "totp",
				});
			}
			if (
				operation !== "verify-mfa" ||
				!("code" in input.data) ||
				!task.factorDigest ||
				task.factorDigest !== (await factor())
			)
				return invalid();
			const result = await enrollment.verify(request, {
				method: "totp",
				code: input.data.code,
			});
			if (result.status === "rejected")
				return reply(
					{ code: result.code, message: result.message },
					result.httpStatus,
				);
			if (result.status !== "rotated") return expired();
			const { session, user: profile, headers } = result.value;
			for (const cookie of result.setCookies)
				headers.append("Set-Cookie", cookie);
			return reply({ session, user: profile }, 200, headers);
		});
	}
	return { begin, dispatch };
}
