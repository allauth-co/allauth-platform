import { createHmac } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthPolicy } from "../auth-policy/policy";
import { clerkCompatiblePasswords } from "../clerk-password";
import { securitySubject } from "../control/security-policy";
import { readLegacySessionCookie } from "./legacy-session-cookie";
import type { createOwnedProjectMfa } from "./owned-mfa";
import { projectPasswordResetRequired } from "./owned-password-reset";
import type {
	createProjectEngineStore,
	ProjectSession,
	ProjectUser,
} from "./owned-project-engine-store";
import type { createOwnedProjectSecurity } from "./owned-project-security";
import { consumeProxySessionCheck } from "./session-introspection-admission";

type BrowserSession = {
	token: string;
	session: ProjectSession;
	user: ProjectUser;
};
const verifyInput = z.strictObject({
	password: z.string().min(1).max(128),
	code: z
		.string()
		.regex(/^\d{6}$/)
		.optional(),
});
const devicesInput = z.strictObject({
	offset: z.number().int().min(0).max(100000).optional(),
});
const forgetInput = z.union([
	z.strictObject({
		id: z.string().min(1).max(160),
		kind: z.enum(["recognized", "mfa"]),
	}),
	z.strictObject({ all: z.literal(true) }),
]);

function reply(body: object, status = 200, headers = new Headers()) {
	headers.set("Cache-Control", "no-store");
	headers.set("Pragma", "no-cache");
	return Response.json(body, { status, headers });
}
const unavailable = () =>
	reply(
		{ code: "UNAUTHORIZED", message: "Sign in to a verified project account." },
		401,
	);
const invalid = () =>
	reply(
		{ code: "INVALID_BODY", message: "Supply a valid security request." },
		400,
	);
const blocked = () =>
	reply({ code: "FORBIDDEN", message: "This action is unavailable." }, 403);

/** Browser-only proof for recent sign-in checks. Never renew the session or update its creation time. */
export function createProjectReauthentication(options: {
	policy: AuthPolicy;
	schema: string;
	prefix: string;
	secret: string;
	securitySecret: string;
	store: ReturnType<typeof createProjectEngineStore>;
	mfa: Pick<
		ReturnType<typeof createOwnedProjectMfa>,
		"reverifyTotp" | "trustedDeviceIdentifier"
	>;
	security: ReturnType<typeof createOwnedProjectSecurity>;
	read(headers: Headers, client?: PoolClient): Promise<BrowserSession | null>;
	admit(request: Request, operation: string): Promise<Response | null>;
	readBody(request: Request): Promise<unknown>;
	writeCookie(
		headers: Headers,
		name: string,
		value: string,
		maxAge: number,
	): void;
}) {
	const { policy, security, store, mfa, prefix } = options;
	const cookieName = prefix + "reverified";
	const seconds = policy.accountSecurity?.reverificationSeconds ?? 300;
	const fingerprint = (...values: string[]) =>
		createHmac("sha256", options.secret)
			.update(JSON.stringify(["reauth:v1", options.schema, ...values]))
			.digest("base64url");
	function proof(
		headers: Headers,
		current: BrowserSession,
		issued: number,
		expires: number,
	) {
		const context = fingerprint(
			"proof",
			headers.get("origin") ?? "",
			current.session.id,
			current.token,
			current.user.id,
			current.user.email,
			current.user.role ?? "",
			String(Boolean(current.user.twoFactorEnabled)),
			String(issued),
			String(expires),
		);
		return [issued, expires, context].join(".");
	}
	function fresh(headers: Headers, current: BrowserSession) {
		const now = Date.now();
		const elapsed = now - Date.parse(current.session.createdAt);
		if (elapsed >= 0 && elapsed < seconds * 1000) return true;
		if (headers.has("authorization") || !headers.has("origin")) return false;
		const cookie = readLegacySessionCookie(headers, cookieName, options.secret);
		if (!cookie) return false;
		const [start, end] = cookie.split(".", 2);
		const issued = Number(start),
			expires = Number(end);
		return (
			canVerify(current.user) &&
			current.user.emailVerified &&
			!current.user.isAnonymous &&
			Number.isSafeInteger(issued) &&
			issued <= now &&
			now - issued < seconds * 1000 &&
			Number.isSafeInteger(expires) &&
			expires > now &&
			cookie === proof(headers, current, issued, expires)
		);
	}
	async function authority(
		client: PoolClient,
		request: Request,
		expected: BrowserSession,
	) {
		const user = await store.lockUser(client, expected.user.id);
		if (
			!user?.emailVerified ||
			user.banned ||
			user.directoryDisabled ||
			user.isAnonymous ||
			(await projectPasswordResetRequired(client, user.id)) ||
			!(await store.lockSession(client, expected.token, user.id, false))
		)
			return null;
		const current = await options.read(request.headers, client);
		if (
			!current ||
			current.session.id !== expected.session.id ||
			current.user.id !== user.id
		)
			return null;
		return current;
	}
	function canVerify(user: ProjectUser) {
		return (
			policy.emailAndPasswordEnabled &&
			!user.directoryManaged &&
			(!policy.phoneAuthentication?.smsSecondFactor || user.twoFactorEnabled) &&
			(!policy.sessionTasks?.requireMfaEnrollment || user.twoFactorEnabled)
		);
	}
	async function reverify(
		request: Request,
		current: BrowserSession,
		body: unknown,
	) {
		const parsed = verifyInput.safeParse(body);
		if (!parsed.success) return invalid();
		const user = current.user;
		const restart = () =>
			reply(
				{
					code: "SIGN_IN_REQUIRED",
					message: "Sign in again with your usual method.",
				},
				403,
			);
		if (!canVerify(user)) return restart();
		const retry = await store.transaction(async (client) => {
			if (await security.admit(client, request, { email: user.email }))
				return blocked();
			const admission = await consumeProxySessionCheck(
				client,
				"reauth:" + fingerprint("account", user.id),
				{ max: 5, window: 60 },
			);
			return admission.allowed
				? null
				: reply(
						{ code: "TOO_MANY_REQUESTS", message: "Wait before trying again." },
						429,
						new Headers({ "Retry-After": String(admission.retryAfter) }),
					);
		});
		if (retry) return retry;
		const credential = await store.credential(user.email);
		const hash = credential?.password;
		if (!hash || credential.id !== user.id) return restart();
		// Run password verification outside locks, then recheck both the session and credential.
		const { password, code } = parsed.data;
		const verified = await clerkCompatiblePasswords.verify({ hash, password });
		return store.transaction(async (client) => {
			const locked = await authority(client, request, current);
			if (
				!locked ||
				!canVerify(locked.user) ||
				locked.user.email !== user.email
			)
				return unavailable();
			const existing = await store.credential(locked.user.email, client);
			if (!existing || existing.id !== user.id || existing.password !== hash)
				return unavailable();
			const denied = await security.passwordBlocked(
				client,
				request,
				user.id,
				hash,
				verified,
			);
			let success = verified && !denied;
			if (success && locked.user.twoFactorEnabled) {
				// Deny concurrent reuse throughout the verifier's three 30-second time steps.
				success = Boolean(
					code &&
						(
							await consumeProxySessionCheck(
								client,
								"reauth-code:" + fingerprint("factor", user.id, code),
								{ max: 1, window: 90 },
							)
						).allowed &&
						(await mfa.reverifyTotp(client, user.id, code)),
				);
			}
			const path = "/session/reverify";
			await store.recordEvent(client, {
				type: "auth.reverification",
				outcome: success ? "success" : "failure",
				actorId: user.id,
				userId: user.id,
				metadata: { path },
			});
			if (!success) {
				await security.failed(client, request, path, { email: user.email });
				return reply(
					{
						code: "INVALID_PROOF",
						message: "Check your password and any required authenticator code.",
					},
					403,
				);
			}
			const issued = Date.now();
			const expiresAt = Math.min(
				issued + seconds * 1000,
				Date.parse(locked.session.expiresAt),
			);
			if (expiresAt <= issued) return unavailable();
			const headers = new Headers();
			options.writeCookie(
				headers,
				cookieName,
				proof(request.headers, locked, issued, expiresAt),
				Math.floor((expiresAt - issued) / 1000),
			);
			return reply(
				{ verified: true, expiresAt: new Date(expiresAt).toISOString() },
				200,
				headers,
			);
		});
	}

	async function browserIdentifiers(headers: Headers, userId: string) {
		const token = readLegacySessionCookie(
			headers,
			prefix + "control_device",
			options.securitySecret,
		);
		const known =
			token && /^[a-f\d]{64}$/.test(token)
				? await securitySubject(options.securitySecret, "device", token)
				: null;
		return { known, trust: mfa.trustedDeviceIdentifier(userId, headers) };
	}
	async function devices(
		client: PoolClient,
		request: Request,
		current: BrowserSession,
		body: unknown,
	) {
		const parsed = devicesInput.safeParse(body);
		if (!parsed.success) return invalid();
		const { user } = current;
		const { known, trust } = await browserIdentifiers(request.headers, user.id);
		const { rows } = await client.query(
			`SELECT * FROM (
			SELECT id,'recognized' AS kind, "createdAt","lastSeenAt", "lastSeenAt"+interval '180 days' AS "expiresAt",
			"deviceHash" IS NOT DISTINCT FROM $2 AS current
			FROM "allauthKnownDevice" WHERE "userId"=$1
			UNION ALL SELECT id,'mfa',"createdAt",NULL,"expiresAt",identifier IS NOT DISTINCT FROM $3
			FROM "verification" WHERE value=$1 AND starts_with(identifier,'trust-device-')
		) devices WHERE "expiresAt">statement_timestamp() ORDER BY current DESC,"createdAt" DESC,kind,id LIMIT 51 OFFSET $4`,
			[user.id, known, trust, parsed.data.offset ?? 0],
		);
		const credential = canVerify(user)
			? await store.credential(user.email, client)
			: null;
		const method =
			credential?.id === user.id && credential.password
				? user.twoFactorEnabled
					? "password-totp"
					: "password"
				: "sign-in";
		return reply({
			devices: rows.slice(0, 50),
			hasMore: rows.length > 50,
			reverification: {
				fresh: fresh(request.headers, current),
				seconds,
				method,
			},
		});
	}

	async function forget(
		client: PoolClient,
		request: Request,
		current: BrowserSession,
		body: unknown,
	) {
		const parsed = forgetInput.safeParse(body);
		if (!parsed.success) return invalid();
		if (!fresh(request.headers, current))
			return reply(
				{
					code: "REVERIFICATION_REQUIRED",
					message: "Confirm your identity before forgetting devices.",
				},
				403,
			);
		const userId = current.user.id;
		const { known, trust } = await browserIdentifiers(request.headers, userId);
		const headers = new Headers();
		const target = parsed.data;
		let forgotten = 0;
		if ("all" in target || target.kind === "recognized") {
			const removed = await client.query<{
				deviceHash: string;
				current: boolean;
			}>(
				`DELETE FROM "allauthKnownDevice" WHERE "userId"=$1 AND ($2::text IS NULL OR id=$2)
				RETURNING "deviceHash", "deviceHash" IS NOT DISTINCT FROM $3 AS current`,
				[userId, "id" in target ? target.id : null, known],
			);
			await security.retireDevices(
				client,
				userId,
				removed.rows.map((row) => row.deviceHash),
			);
			forgotten += removed.rows.length;
			if (removed.rows.some((row) => row.current))
				options.writeCookie(headers, prefix + "control_device", "", 0);
		}
		if ("all" in target || target.kind === "mfa") {
			const removed = await client.query(
				`DELETE FROM "verification" WHERE value=$1 AND starts_with(identifier,'trust-device-') AND ($2::text IS NULL OR id=$2)
				RETURNING identifier IS NOT DISTINCT FROM $3 AS current`,
				[userId, "id" in target ? target.id : null, trust],
			);
			forgotten += removed.rows.length;
			if (removed.rows.some((row) => row.current))
				options.writeCookie(headers, prefix + "trust_device", "", 0);
		}
		if (forgotten)
			await store.recordEvent(client, {
				type: "security.device-forgotten",
				outcome: "success",
				actorId: userId,
				userId,
				metadata: { path: "/session/forget-device", count: forgotten },
			});
		return reply({ forgotten }, 200, headers);
	}

	async function dispatch(request: Request, path: string) {
		if (request.method !== "POST" || new URL(request.url).search)
			return invalid();
		const current = await options.read(request.headers);
		if (!current?.user.emailVerified || current.user.isAnonymous)
			return unavailable();
		const admission = await options.admit(request, path);
		if (admission) return admission;
		const body = await options.readBody(request);
		if (path === "/session/reverify") return reverify(request, current, body);
		return store.transaction(async (client) => {
			const locked = await authority(client, request, current);
			if (!locked) return unavailable();
			if (path === "/session/devices")
				return devices(client, request, locked, body);
			if (path === "/session/forget-device")
				return forget(client, request, locked, body);
			return invalid();
		});
	}
	return { dispatch, fresh };
}
