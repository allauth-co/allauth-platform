import type { Pool, PoolClient } from "pg";
import type { AccountSecurity } from "../auth-policy/policy";
import {
	controlEventAttributes,
	sanitizeControlMetadata,
} from "../control/event-metadata";
import type { ControlEventInput } from "../control/types";
import type { ProjectBackchannelTarget } from "./owned-project-backchannel-logout";
import { checkedProjectSchema } from "./validation";

export const projectBackchannelTargetsSql = `SELECT s.id AS "sessionId", s."userId", c."clientId", c."backchannelLogoutUri" AS url
	FROM (
		SELECT "sessionId", "clientId" FROM "oauthRefreshToken" WHERE "sessionId" = ANY($1::text[])
		UNION
		SELECT "sessionId", "clientId" FROM "oauthAccessToken" WHERE "sessionId" = ANY($1::text[])
	) affected
	JOIN "session" s ON s.id = affected."sessionId"
	JOIN "oauthClient" c ON c."clientId" = affected."clientId"
	WHERE c.disabled IS DISTINCT FROM true AND NULLIF(c."backchannelLogoutUri", '') IS NOT NULL`;

export interface ProjectUser {
	id: string;
	name: string;
	email: string;
	emailVerified: boolean;
	image: string | null;
	createdAt: Date | string;
	updatedAt: Date | string;
	role: string | null;
	banned: boolean | null;
	twoFactorEnabled: boolean | null;
	directoryManaged: boolean | null;
	directoryDisabled: boolean | null;
	isAnonymous: boolean | null;
	publicMetadata: unknown;
	username: string | null;
	displayUsername: string | null;
}

export interface ProjectSession {
	id: string;
	userId: string;
	expiresAt: string;
	createdAt: string;
	updatedAt: string;
	ipAddress: string | null;
	userAgent: string | null;
	activeOrganizationId: string | null;
	activeTeamId: string | null;
	impersonatedBy: string | null;
}

const userFields = `u.id, u.name, u.email, u."emailVerified", u.image, u."createdAt",
	u."updatedAt", u.role, u.banned, u."twoFactorEnabled", u."directoryManaged",
	u."directoryDisabled", u."isAnonymous", u."publicMetadata", u.username, u."displayUsername"`;
const sessionFields = `s.id, s."userId", s."expiresAt", s."createdAt", s."updatedAt", s."ipAddress",
	s."userAgent", s."activeOrganizationId", s."activeTeamId", s."impersonatedBy"`;

export function projectUserResponse(user: ProjectUser) {
	return {
		id: user.id,
		name: user.name,
		email: user.email,
		emailVerified: user.emailVerified,
		image: user.image,
		createdAt: new Date(user.createdAt).toISOString(),
		updatedAt: new Date(user.updatedAt).toISOString(),
		role: user.role,
		banned: user.banned,
		twoFactorEnabled: user.twoFactorEnabled,
		isAnonymous: user.isAnonymous,
		publicMetadata: user.publicMetadata,
		username: user.username,
		displayUsername: user.displayUsername,
	};
}

interface Credential extends ProjectUser {
	password: string | null;
	enrolledFactor: boolean;
}

const commitEffects = new WeakMap<PoolClient, (() => void)[]>();

/** Mark an in-memory effect ready only after the transaction actually commits. */
export function afterOwnedProjectCommit(
	client: PoolClient,
	effect: () => void,
) {
	const effects = commitEffects.get(client);
	if (!effects)
		throw new Error("A project transaction is required for commit effects.");
	effects.push(effect);
}

/** Roll back provisional writes and their effects without undoing earlier admissions. */
export async function checkpointOwnedProjectWrites(client: PoolClient) {
	const effects = commitEffects.get(client);
	if (!effects)
		throw new Error(
			"A project transaction is required for a write checkpoint.",
		);
	const effectCount = effects.length;
	await client.query("SAVEPOINT owned_project_writes");
	return async () => {
		await client.query("ROLLBACK TO SAVEPOINT owned_project_writes");
		effects.length = effectCount;
	};
}

/** Resume only an internal identifier read from a verified proof under a row lock. */
export async function resumeAuthAttempt(
	client: PoolClient,
	attemptId?: string | null,
) {
	if (
		attemptId &&
		/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
			attemptId,
		)
	)
		await client.query(
			"SELECT set_config('allauth.auth_attempt_id', $1, true)",
			[attemptId],
		);
}

/** All calls in a transaction, including database triggers, use the selected realm's schema. */
export function createProjectEngineStore(
	database: Pool,
	schemaName: string,
	limits?: AccountSecurity,
) {
	const schema =
		schemaName === "public" ? "public" : checkedProjectSchema(schemaName);
	const bounded = Boolean(limits?.absoluteSeconds || limits?.idleSeconds);
	const renewalDeadline = bounded
		? 'COALESCE(s."allauthRenewalExpiresAt", s."expiresAt")'
		: 's."expiresAt"';
	// Sample database time after acquiring the row lock. A queued touch or
	// renewal can outlive the session it observed at statement start.
	const lockedClock = `WITH locked AS MATERIALIZED (
		SELECT id FROM "${schema}"."session" WHERE token=$1 FOR UPDATE
	), checked AS MATERIALIZED (
		SELECT id, clock_timestamp() AS checked_at FROM locked
	)`;

	async function transaction<T>(work: (client: PoolClient) => Promise<T>) {
		const client = await database.connect();
		let discardConnection = false;
		let result: T;
		const effects: (() => void)[] = [];
		commitEffects.set(client, effects);
		try {
			await client.query("BEGIN");
			// Only the current transaction can supply an attempt ID. Old writers and
			// pre-migration realms continue to use the same event insert contract.
			await client.query(
				// SET preserves the caller's option to choose transaction isolation
				// before the first query. Both values are server-owned.
				`SET LOCAL search_path TO "${schema}", pg_temp; SET LOCAL allauth.auth_attempt_id TO '${crypto.randomUUID()}'`,
			);
			result = await work(client);
			await client.query("COMMIT");
		} catch (error) {
			try {
				await client.query("ROLLBACK");
			} catch {
				discardConnection = true;
			}
			throw error;
		} finally {
			commitEffects.delete(client);
			client.release(discardConnection);
		}
		for (const effect of effects) effect();
		return result;
	}

	async function credential(
		value: string,
		client?: PoolClient,
		field: "email" | "username" = "email",
	) {
		const result = await (client ?? database).query<Credential>(
			`SELECT ${userFields}, a.password, EXISTS (
				SELECT 1 FROM "${schema}"."twoFactor" f WHERE f."userId" = u.id
			) AS "enrolledFactor"
			FROM "${schema}"."user" u
			JOIN "${schema}"."account" a ON a."userId" = u.id
			WHERE u.${field === "email" ? "email" : "username"} = $1 AND a."providerId" = 'credential' AND a."accountId" = u.id
			ORDER BY a.id LIMIT 2${client ? " FOR UPDATE OF u, a" : ""}`,
			[value],
		);
		return result.rows.length === 1 ? result.rows[0] : null;
	}

	async function lockUser(client: PoolClient, userId: string) {
		const result = await client.query<ProjectUser>(
			`SELECT ${userFields} FROM "${schema}"."user" u WHERE u.id = $1 FOR UPDATE OF u`,
			[userId],
		);
		return result.rows[0] ?? null;
	}

	async function lockProviderIdentity(
		client: PoolClient,
		provider: string,
		subject: string,
	) {
		// The legacy account table has no unique provider/subject constraint.
		await client.query(
			"SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", // cspell:ignore xact
			[`${schema}\n${provider}\n${subject}`],
		);
	}

	async function lockSession(
		client: PoolClient,
		token: string,
		userId: string,
		fresh: boolean,
	) {
		const result = await client.query(
			`SELECT id FROM "${schema}"."session" WHERE token = $1 AND "userId" = $2
				AND "expiresAt" > statement_timestamp() AND "impersonatedBy" IS NULL
				AND (NOT $3::boolean OR "createdAt" > statement_timestamp() - interval '1 day') FOR UPDATE`,
			[token, userId, fresh],
		);
		return result.rowCount === 1;
	}

	async function session(
		token: string,
		refreshWindow: number,
		client?: PoolClient,
		options?: { includeExpired: boolean },
	) {
		const result = await (client ?? database).query<{
			session: ProjectSession;
			user: ProjectUser;
			refreshDue: boolean;
			expired: boolean;
		}>(
			`SELECT row_to_json(exposed) AS session, row_to_json(u) AS "user",
				${renewalDeadline} <= statement_timestamp() + $2::int * interval '1 second' AS "refreshDue",
				s."expiresAt" <= statement_timestamp() AS expired
			FROM "${schema}"."session" s CROSS JOIN LATERAL (SELECT ${sessionFields}) exposed
			JOIN LATERAL (SELECT ${userFields} FROM "${schema}"."user" u WHERE u.id = s."userId") u ON true
			WHERE s.token = $1 AND ($3::boolean OR s."expiresAt" > statement_timestamp())`,
			[token, refreshWindow, options?.includeExpired ?? false],
		);
		return result.rows[0] ?? null;
	}

	async function createSession(
		client: PoolClient,
		data: {
			id: string;
			token: string;
			userId: string;
			expiresIn: number;
			priorSignIn?: string;
			ip: string;
			userAgent: string;
			activeOrganizationId?: string | null;
			activeTeamId?: string | null;
		},
	) {
		const started = "COALESCE($9::timestamptz, statement_timestamp())";
		const renewal = "statement_timestamp() + $4::int * interval '1 second'";
		const absolute = `${started} + $10::int * interval '1 second'`;
		const expires = bounded
			? `LEAST(${renewal}, ${absolute}, statement_timestamp() + $11::int * interval '1 second')`
			: renewal;
		const result = await client.query<{ session: ProjectSession }>(
			`WITH inserted AS (INSERT INTO "session" (id, token, "userId", "createdAt", "updatedAt", "expiresAt", "ipAddress", "userAgent",
				"activeOrganizationId", "activeTeamId"${bounded ? ', "allauthRenewalExpiresAt", "allauthAbsoluteExpiresAt"' : ""})
			 VALUES ($1, $2, $3, ${started}, statement_timestamp(),
				${expires}, $5, $6, $7, $8${bounded ? `, ${renewal}, ${absolute}` : ""}) RETURNING *)
			 SELECT row_to_json(s) AS session FROM (SELECT ${sessionFields} FROM inserted s) s`,
			[
				data.id,
				data.token,
				data.userId,
				data.expiresIn,
				data.ip,
				data.userAgent,
				data.activeOrganizationId ?? null,
				data.activeTeamId ?? null,
				data.priorSignIn ?? null,
				...(bounded
					? [limits?.absoluteSeconds ?? null, limits?.idleSeconds ?? null]
					: []),
			],
		);
		return result.rows[0]!.session;
	}

	async function refresh(
		token: string,
		expiresIn: number,
		updateAge: number,
		client?: PoolClient,
	) {
		// An expired, concurrently revoked or concurrently refreshed session cannot be extended here.
		const renewal = "checked.checked_at + $2::int * interval '1 second'";
		const writeExpiry = bounded
			? `"allauthRenewalExpiresAt" = ${renewal}, "expiresAt" = LEAST(${renewal},s."allauthAbsoluteExpiresAt",checked.checked_at + $4::int * interval '1 second')`
			: `"expiresAt" = ${renewal}`;
		const result = await (client ?? database).query<{
			expiresAt: Date;
			updatedAt: Date;
		}>(
			`${lockedClock} UPDATE "${schema}"."session" s
			SET ${writeExpiry}, "updatedAt" = checked.checked_at
			FROM "${schema}"."user" u, checked
			WHERE s.id=checked.id AND s.token = $1 AND u.id = s."userId" AND s."expiresAt" > checked.checked_at
				AND ${renewalDeadline} <= checked.checked_at + ($2::int - $3::int) * interval '1 second'
				AND s."impersonatedBy" IS NULL AND u.banned IS DISTINCT FROM true
				AND u."directoryDisabled" IS DISTINCT FROM true
			RETURNING s."expiresAt", s."updatedAt"`,
			[
				token,
				expiresIn,
				updateAge,
				...(bounded ? [limits?.idleSeconds ?? null] : []),
			],
		);
		const row = result.rows[0];
		return row
			? {
					expiresAt: row.expiresAt.toISOString(),
					updatedAt: row.updatedAt.toISOString(),
				}
			: null;
	}

	/** Count active use without renewing a cookie, a rolling grant or an expired session. */
	async function touch(token: string) {
		if (!limits?.idleSeconds) return undefined;
		const { rows } = await database.query<{ expiresAt: Date }>(
			`${lockedClock} UPDATE "${schema}"."session" s SET "allauthRenewalExpiresAt"=COALESCE(s."allauthRenewalExpiresAt", s."expiresAt"), "expiresAt" = LEAST(
				COALESCE(s."allauthRenewalExpiresAt",s."expiresAt"),
				s."allauthAbsoluteExpiresAt", checked.checked_at+$2::int*interval '1 second')
			FROM "${schema}"."user" u,checked WHERE s.id=checked.id AND s.token=$1 AND s."expiresAt">checked.checked_at
				AND s."impersonatedBy" IS NULL AND u.id=s."userId"
				AND u.banned IS DISTINCT FROM true AND u."directoryDisabled" IS DISTINCT FROM true
			RETURNING s."expiresAt"`,
			[token, limits.idleSeconds],
		);
		return rows[0]?.expiresAt.toISOString() ?? null;
	}

	async function list(userId: string, client?: PoolClient) {
		return (
			await (client ?? database).query<
				Pick<
					ProjectSession,
					"id" | "createdAt" | "expiresAt" | "ipAddress" | "userAgent"
				>
			>(
				`SELECT id, "createdAt", "expiresAt", "ipAddress", "userAgent" FROM "${schema}"."session"
			WHERE "userId" = $1 AND "expiresAt" > statement_timestamp()
			ORDER BY "createdAt" DESC, id LIMIT 100`,
				[userId],
			)
		).rows;
	}

	/** Preserve the native list's active membership without selecting stored credentials. */
	async function listNativeSessions(userId: string, client: PoolClient) {
		return (
			await client.query<ProjectSession>(
				`SELECT ${sessionFields} FROM "${schema}"."session" s
				 WHERE s."userId" = $1 AND s."expiresAt" > statement_timestamp()
				 ORDER BY s."createdAt" DESC, s.id LIMIT 100`,
				[userId],
			)
		).rows;
	}

	/** Delete only sessions in this realm, recording existing audit events in the same transaction. */
	async function revoke(
		selector:
			| { tokens: string[]; expiredOnly?: boolean; userId?: string }
			| { id: string; userId: string; currentToken: string }
			| { userId: string; exceptActiveToken?: string },
		path: string,
		canDeliverBackchannel = false,
		client?: PoolClient,
		actorId?: string | null,
	) {
		async function remove(client: PoolClient) {
			const selected =
				"tokens" in selector
					? await client.query<{ id: string; userId: string }>(
							`SELECT id, "userId" FROM "session" WHERE token = ANY($1::text[])
							 AND (NOT $2::boolean OR "expiresAt" <= statement_timestamp())
							 AND ($3::text IS NULL OR "userId" = $3) ORDER BY id FOR UPDATE`,
							[
								selector.tokens,
								selector.expiredOnly ?? false,
								selector.userId ?? null,
							],
						)
					: "id" in selector
						? await client.query<{ id: string; userId: string }>(
								`SELECT s.id, s."userId" FROM "session" s
					WHERE s.id = $1 AND s."userId" = $2 AND EXISTS (
						SELECT 1 FROM "session" a JOIN "user" u ON u.id = a."userId"
						WHERE a.token = $3 AND a."userId" = s."userId" AND a."expiresAt" > statement_timestamp()
							AND u."emailVerified" AND u.banned IS DISTINCT FROM true
							AND u."directoryDisabled" IS DISTINCT FROM true AND a."impersonatedBy" IS NULL
					) FOR UPDATE OF s`,
								[selector.id, selector.userId, selector.currentToken],
							)
						: await client.query<{ id: string; userId: string }>(
								`SELECT id, "userId" FROM "session" WHERE "userId" = $1
							 AND ($2::text IS NULL OR (token <> $2 AND "expiresAt" > statement_timestamp()))
							 ORDER BY id FOR UPDATE`,
								[selector.userId, selector.exceptActiveToken ?? null],
							);
			const ids = selected.rows.map((row) => row.id);
			if (!ids.length) return { ids, targets: [] };
			if (path === "/sign-out") {
				// Installed SIWE and SSO use local logout. SAML single logout is disabled.
				const upstream = await client.query(
					`SELECT 1 FROM "account" a
					 WHERE a."userId" = ANY($1::text[])
					 AND a."providerId" NOT IN ('credential', 'allauth', 'allauth_oidc', 'google', 'microsoft', 'apple', 'siwe')
					 AND NOT EXISTS (
						SELECT 1 FROM "ssoProvider" p WHERE p."providerId" = a."providerId"
						AND (NULLIF(trim(p."oidcConfig"), '') IS NOT NULL OR NULLIF(trim(p."samlConfig"), '') IS NOT NULL)
					 ) LIMIT 1`,
					[selected.rows.map((row) => row.userId)],
				);
				if (upstream.rowCount) return null;
			}
			// Capture targets before session deletion clears the grant foreign keys.
			const { rows: targets } = await client.query<ProjectBackchannelTarget>(
				projectBackchannelTargetsSql,
				[ids],
			);
			if (targets.length && !canDeliverBackchannel) return null;

			// The session foreign key clears on deletion. Revoke the linked grants first,
			// retaining offline refresh authority as the native issuer does.
			await client.query(
				`UPDATE "oauthAccessToken" SET revoked = statement_timestamp()
				 WHERE "sessionId" = ANY($1::text[]) AND revoked IS NULL`,
				[ids],
			);
			await client.query(
				`UPDATE "oauthRefreshToken" SET revoked = statement_timestamp()
				 WHERE "sessionId" = ANY($1::text[]) AND revoked IS NULL
				   AND NOT (scopes ? 'offline_access')`,
				[ids],
			);
			await client.query('DELETE FROM "session" WHERE id = ANY($1::text[])', [
				ids,
			]);
			for (const row of selected.rows)
				await recordOwnedProjectEvent(client, {
					type: "session.deleted",
					outcome: "success",
					actorId:
						path === "/sign-out" || actorId === null
							? undefined
							: (actorId ?? row.userId),
					userId: row.userId,
					targetId: row.id,
					metadata: { path },
				});
			return { ids, targets };
		}
		return client ? remove(client) : transaction(remove);
	}

	async function record(
		client: PoolClient,
		type: string,
		outcome: "success" | "failure",
		path: string,
		userId?: string,
		targetId?: string,
		actorId = userId,
	) {
		return recordOwnedProjectEvent(client, {
			type,
			outcome,
			actorId,
			userId,
			targetId,
			metadata: { path },
		});
	}

	return {
		credential,
		createSession,
		list,
		listNativeSessions,
		lockProviderIdentity,
		lockSession,
		lockUser,
		record,
		recordEvent: recordOwnedProjectEvent,
		refresh,
		revoke,
		session,
		touch,
		transaction,
	};
}

export async function recordOwnedProjectEvent(
	client: PoolClient,
	event: ControlEventInput,
) {
	const fields = controlEventAttributes(event);
	await client.query(
		`INSERT INTO "allauthEvent" (id, type, outcome, "actorId", "userId", "organizationId", "clientId", "targetId", "ipAddress", "userAgent", "createdAt", metadata)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE($11::timestamptz, statement_timestamp()), $12::jsonb)`,
		[
			event.id ?? crypto.randomUUID(),
			event.type.slice(0, 128),
			event.outcome,
			fields.actorId ?? null,
			fields.userId ?? null,
			fields.organizationId ?? null,
			fields.clientId ?? null,
			fields.targetId ?? null,
			fields.ipAddress ?? null,
			fields.userAgent ?? null,
			event.createdAt ?? null,
			JSON.stringify(sanitizeControlMetadata(event.metadata)),
		],
	);
}
