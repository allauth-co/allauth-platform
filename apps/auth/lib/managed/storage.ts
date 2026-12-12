import type { PoolClient } from "pg";
import * as z from "zod";
import { readWorkspaceEntitlements } from "../billing/entitlements";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import { httpError } from "../http-error";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import { platformWorkspaceId } from "../workspaces/types";
import type { Budget, Service } from "./policy";
import {
	budgetInput,
	defaultBudget,
	defaultPolicy,
	limitsFor,
	serviceInput,
} from "./policy";
import { providerReadiness } from "./providers";

export const platformServiceScope = {
	workspaceId: platformWorkspaceId,
	realmId: "platform",
};
export type ServiceScope = { workspaceId: string; realmId: string };
const version = z.number().int().min(0);
export const settingUpdate = z
	.object({ version, policy: serviceInput })
	.strict();
export const budgetUpdate = z.object({ version, policy: budgetInput }).strict();

async function readSetting(
	database: WorkspaceDatabase,
	key: string,
	lock = false,
) {
	return (
		await database.query<{ version: number; policy: unknown }>(
			'SELECT version, policy FROM public."allauthServicePolicy" WHERE "realmId"=$1' +
				(lock ? " FOR SHARE" : ""),
			[key],
		)
	).rows[0];
}

/** Read a specific realm. No setting is inherited from another realm. */
export async function readServicePolicy(
	database: WorkspaceDatabase,
	realmId: string,
	lock = false,
) {
	const row = await readSetting(database, realmId, lock);
	return {
		version: row?.version ?? 0,
		policy: row ? serviceInput.parse(row.policy) : defaultPolicy,
	};
}

export async function readBudget(database: WorkspaceDatabase, lock = false) {
	const row = await readSetting(database, "budget", lock);
	return {
		version: row?.version ?? 0,
		policy: row ? budgetInput.parse(row.policy) : defaultBudget,
	};
}

/** Compare-and-swap within the same transaction as the role check and audit record. */
export async function saveServiceSetting(
	client: PoolClient,
	key: string,
	value: unknown,
) {
	const input = (key === "budget" ? budgetUpdate : settingUpdate).parse(value);
	const result = await client.query(
		input.version === 0
			? 'INSERT INTO public."allauthServicePolicy" ("realmId",version,policy) VALUES ($1,1,$2) ON CONFLICT DO NOTHING'
			: 'UPDATE public."allauthServicePolicy" SET version=version+1, policy=$2, "updatedAt"=NOW() WHERE "realmId"=$1 AND version=$3',
		input.version === 0
			? [key, input.policy]
			: [key, input.policy, input.version],
	);
	if (!result.rowCount)
		throw httpError("CONFLICT", {
			message: "Settings have changed. Refresh before saving.",
		});
	return { version: input.version + 1, policy: input.policy };
}

async function quota(
	database: WorkspaceDatabase,
	env: AuthEnvironment,
	workspaceId: string,
	now: Date,
	lock: boolean,
) {
	const month = now.toISOString().slice(0, 7) + "-01";
	const budget = await readBudget(database, lock);
	const plan =
		setting(env, "ALLAUTH_DEPLOYMENT_MODE") === "self-hosted"
			? "self-hosted"
			: workspaceId === platformWorkspaceId
				? "internal"
				: (await readWorkspaceEntitlements(workspaceId, env, { database, now }))
						.plan;
	return { month, budget: budget.policy, plan };
}

/** Counters are shared across applications and reset on a UTC calendar boundary. */
export async function serviceUsage(
	database: WorkspaceDatabase,
	env: AuthEnvironment,
	workspaceId: string,
	now = new Date(),
) {
	const { month, plan, budget } = await quota(
		database,
		env,
		workspaceId,
		now,
		false,
	);
	const counters = await database.query<{
		scope: string;
		service: Service;
		used: number;
	}>(
		"SELECT scope,service,used FROM public.\"allauthServiceUsage\" WHERE month=$1 AND scope IN ($2,'global')",
		[month, workspaceId],
	);
	const usage = (key: keyof Budget) => {
		const limits = limitsFor(budget, plan, key);
		const count = (scope: string) =>
			counters.rows.find((r) => r.scope === scope && r.service === key)?.used ??
			0;
		return {
			used: count(workspaceId),
			limit: limits?.[1] ?? null,
			available:
				!limits ||
				(count("global") < limits[0] && count(workspaceId) < limits[1]),
			...(workspaceId === platformWorkspaceId
				? { globalUsed: count("global") }
				: {}),
		};
	};
	return {
		plan,
		resetsAt: new Date(
			Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1),
		).toISOString(),
		sms: usage("sms"),
		challenge: usage("challenge"),
	};
}

/** Reserve a provider attempt before network I/O. Roll back both counters on refusal.
 * The caller must supply a dedicated transaction and propagate a quota error.
 */
export async function reserveService(
	client: PoolClient,
	env: AuthEnvironment,
	scope: ServiceScope,
	service: Service,
	now = new Date(),
	expectedVersion?: number,
) {
	const { policy, version } = await readServicePolicy(
		client,
		scope.realmId,
		true,
	);
	if (
		!policy[service] ||
		(expectedVersion !== undefined && version !== expectedVersion)
	)
		throw httpError("CONFLICT", {
			message: "This sign-in option is disabled.",
		});
	const { month, plan, budget } = await quota(
		client,
		env,
		scope.workspaceId,
		now,
		true,
	);
	const limits = limitsFor(budget, plan, service);
	for (const [key, limit] of [
		["global", limits?.[0]],
		[scope.workspaceId, limits?.[1]],
	] as const) {
		const result = await client.query(
			`INSERT INTO public."allauthServiceUsage" AS u (scope,service,month,used)
			 SELECT $1,$2,$3::date,1 WHERE $4::int>0
			 ON CONFLICT (month,service,scope) DO UPDATE SET used=u.used+1 WHERE u.used < $4`,
			[key, service, month, limit ?? 2147483647],
		);
		if (!result.rowCount)
			throw httpError("TOO_MANY_REQUESTS", {
				message: "Monthly limit reached. Use another sign-in method.",
			});
	}
}

/** Optional fields keep legacy clients and deployments with no configured services unchanged. */
export async function publicServiceFlags(
	database: WorkspaceDatabase,
	env: AuthEnvironment,
	realmId: string,
) {
	const { policy, version } = await readServicePolicy(database, realmId);
	const ready = providerReadiness(env);
	return {
		...(version ? { phoneSettings: true } : {}),
		...(policy.sms && ready.sms ? { sms: true } : {}),
		...(policy.challenge ? { botChallenge: true } : {}),
	};
}
