import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import * as z from "zod";
import { json, platformApiRoute, requireSameOrigin } from "../api";
import { withProjectSettingsWrite } from "../auth-policy/serialization";
import type { AuthEnvironment } from "../configuration";
import { authOrigin, setting } from "../configuration";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import {
	openLegacyUnversionedRecord,
	sealLegacyUnversionedRecord,
} from "../legacy-encrypted-record";
import type { Project } from "../projects/registry";
import { getProject, projectRegistryPool } from "../projects/registry";
import { checkedProjectSchema } from "../projects/validation";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import {
	requireWorkspaceActor,
	requireWorkspacePrincipal,
} from "../workspaces/authorization";
import type { Patch, PublicSettings, Secrets, Settings } from "./settings";
import {
	hasSeatTerms,
	initialSettings,
	secrets,
	settingsPatch,
	tenantSettings,
} from "./settings";

export type Binding = Pick<
	Project,
	"id" | "workspaceId" | "environment" | "slug" | "primaryOrigin" | "schemaName"
>;
export type Integration = {
	revenueEnabledAt?: Date | null;
	version: number;
	settings: Settings;
	credentials: Secrets;
	usageKeyHash: string | null;
	signingKey?: string;
};
export type ActiveIntegration = Integration & {
	provider: NonNullable<Settings["provider"]>;
	apiKey: string;
	live: boolean;
};
export function digest(value: string) {
	return createHash("sha256").update(value).digest("hex");
}
/** No email address, organization name or raw AllAuth identifier is sent as an external ID. */
export function customerReference(
	project: Binding,
	owner: { userId: string } | { organizationId: string },
) {
	return (
		"aa_" +
		digest(
			JSON.stringify([
				project.id,
				"userId" in owner
					? ["user", owner.userId]
					: ["organization", owner.organizationId],
			]),
		).slice(0, 40)
	);
}

function keyFor(env: AuthEnvironment, project: Binding, version: number) {
	const key = setting(env, "ALLAUTH_AUTH_SECRET");
	if (key.length < 32) throw httpError("SERVICE_UNAVAILABLE");
	return createHmac("sha256", key)
		.update(
			JSON.stringify([
				"allauth:tenant-billing:v1",
				project.id,
				project.environment,
				version,
			]),
		)
		.digest("hex");
}

export async function readIntegration(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Binding,
): Promise<Integration> {
	const row = (
		await db.query<{
			version: number;
			settings: unknown;
			credentials: string;
			revenueEnabledAt: Date | null;
			usageKeyHash: string | null;
		}>(
			'SELECT version,settings,credentials,"usageKeyHash","revenueEnabledAt" FROM public."allauthTenantIntegration" WHERE "projectId"=$1',
			[project.id],
		)
	).rows[0];
	if (!row)
		return {
			version: 0,
			settings: initialSettings,
			credentials: {},
			usageKeyHash: null,
		};
	const plaintext = openLegacyUnversionedRecord(
		row.credentials,
		keyFor(env, project, row.version),
	);
	const envelope = z
		.strictObject({
			credentials: secrets,
			signingKey: z
				.string()
				.regex(/^aatu_[\w-]{43}$/)
				.optional(),
		})
		.parse(JSON.parse(plaintext));
	return { ...row, settings: tenantSettings.parse(row.settings), ...envelope };
}

export function activate(
	input: Integration,
	project: Binding,
): ActiveIntegration {
	const { provider, enabled } = input.settings;
	if (
		input.settings.plans.some(hasSeatTerms) &&
		(project.environment !== "development" ||
			!/^(?:sk|rk)_test_/.test(input.credentials.apiKey ?? ""))
	)
		throw httpError("NOT_FOUND");
	if (!provider || !enabled || !input.credentials.apiKey)
		throw httpError("NOT_FOUND", {
			message: "Billing is unavailable for this application.",
		});
	return {
		...input,
		provider,
		apiKey: input.credentials.apiKey,
		live: project.environment === "production",
	};
}

/** Read just the saved catalog for the already authenticated hosted settings page. */
export async function seatPreviewsEnabled(
	project: Binding,
	db: WorkspaceDatabase,
) {
	if (project.environment !== "development") return false;
	const result = await db.query<{ settings: unknown }>(
		'SELECT settings FROM public."allauthTenantIntegration" WHERE "projectId"=$1',
		[project.id],
	);
	const settings = tenantSettings.safeParse(result.rows[0]?.settings).data;
	return !!settings?.enabled && settings.plans.some(hasSeatTerms);
}

export function mergeCredentials(
	previous: Integration,
	input: Patch,
	project: Binding,
): Secrets {
	const { settings } = input;
	if (
		settings.plans.some(hasSeatTerms) &&
		project.environment !== "development"
	)
		throw httpError("BAD_REQUEST", {
			message:
				"Included seats and plan ceilings require a Development Stripe sandbox.",
		});
	if (
		project.environment === "production" &&
		(settings.enabled || settings.dub.enabled) &&
		!input.confirmProduction
	)
		throw httpError("BAD_REQUEST", {
			message: "Confirm production configuration before enabling integrations.",
		});
	const unchanged =
		previous.settings.provider === settings.provider &&
		previous.settings.site === settings.site;
	const next = {
		...(unchanged
			? previous.credentials
			: { dubToken: previous.credentials.dubToken }),
		...input.secrets,
	};
	if (settings.dub.enabled && !next.dubToken)
		throw httpError("BAD_REQUEST", { message: "Add your Dub API token." });
	if (settings.enabled) {
		const production = project.environment === "production";
		if (
			!next.apiKey ||
			(settings.provider !== "autumn" && !next.webhookSecret) ||
			(settings.provider === "chargebee" && !next.webhookUser)
		)
			throw httpError("BAD_REQUEST", {
				message: "Complete the provider credentials and webhook configuration.",
			});
		if (
			(settings.provider === "stripe" &&
				!(production ? /^(?:sk|rk)_live_/ : /^(?:sk|rk)_test_/).test(
					next.apiKey,
				)) ||
			(settings.provider === "chargebee" &&
				settings.site.endsWith("-test") === production) ||
			(settings.provider === "autumn" &&
				(!next.apiKey.startsWith("am_sk_") ||
					next.apiKey.startsWith("am_sk_test_") === production)) ||
			(settings.provider === "commet" &&
				(!/^(?:ck|rk)_/.test(next.apiKey) ||
					/^(?:ck|rk)_sandbox_/.test(next.apiKey) === production))
		)
			throw httpError("BAD_REQUEST", {
				message: "Use the provider account for the selected environment.",
			});
	}
	return next;
}

async function view(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Binding,
	integration: Integration,
): Promise<PublicSettings> {
	const { version, settings, credentials, usageKeyHash } = integration;
	const status = (
		await db.query<{
			pending: number;
			failed: number;
			lastReconciled: Date | null;
		}>(
			`SELECT count(*) FILTER (WHERE attempts<8)::int AS pending, count(*) FILTER (WHERE attempts>=8)::int AS failed,
		(SELECT max("checkedAt") FROM public."allauthTenantCustomer" WHERE "projectId"=$1) AS "lastReconciled"
		FROM public."allauthTenantEvent" WHERE "projectId"=$1 AND "completedAt" IS NULL`,
			[project.id],
		)
	).rows[0]!;
	const base = `${authOrigin(env)}/api/projects/${project.slug}/tenant-billing`;
	return {
		version,
		settings,
		canManage: true,
		revenueEnabledAt: integration.revenueEnabledAt?.toISOString() ?? null,
		environment: project.environment,
		configured: {
			apiKey: !!credentials.apiKey,
			webhookSecret: !!credentials.webhookSecret,
			webhookUser: !!credentials.webhookUser,
			dubToken: !!credentials.dubToken,
		},
		usageKeyConfigured: !!usageKeyHash,
		webhookUrl: base + "/webhook",
		usageUrl: base + "/usage",
		pending: status.pending,
		failed: status.failed,
		lastReconciled: status.lastReconciled?.toISOString() ?? null,
	};
}

/** Save settings, key rotation and audit evidence in one serialized, environment-scoped write. */
export async function updateIntegration(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	project: Binding,
	actor: string,
	input: Patch,
) {
	const previous = await readIntegration(db, env, project);
	if (previous.version !== input.version)
		throw httpError("CONFLICT", {
			message: "Settings changed. Reload before saving.",
		});
	const settings = input.settings;
	const switching =
		previous.settings.provider !== settings.provider ||
		previous.settings.site !== settings.site;
	if (
		switching &&
		(
			await db.query(
				`SELECT 1 FROM public."allauthTenantCustomer"
		WHERE "projectId"=$1 AND ("checkoutUntil">now() OR "leaseUntil">now() OR status NOT IN ('none','canceled','expired')) LIMIT 1`,
				[project.id],
			)
		).rows.length
	)
		throw httpError("CONFLICT", {
			message:
				"Resolve pending checkouts and subscriptions before switching providers.",
		});
	if (
		switching &&
		(
			await db.query(
				`SELECT 1 FROM public."allauthTenantEvent" WHERE "projectId"=$1 AND kind IN ('usage','seats')
		AND "completedAt" IS NULL AND attempts<8 LIMIT 1`,
				[project.id],
			)
		).rowCount
	)
		throw httpError("CONFLICT", {
			message:
				"Wait for queued usage and seat changes before switching providers.",
		});
	const credentials = mergeCredentials(previous, input, project);
	if (
		input.revenueReporting &&
		(!settings.enabled || settings.provider !== "stripe")
	)
		throw httpError("BAD_REQUEST", {
			message: "Enable Stripe customer billing before reporting revenue.",
		});
	const changedTerms = settings.plans.filter((plan) => {
		const old = previous.settings.plans.find(
			(item) => item.product === plan.product,
		);
		return (
			(hasSeatTerms(plan) || !!(old && hasSeatTerms(old))) &&
			(!old ||
				old.includedSeats !== plan.includedSeats ||
				old.maxSeats !== plan.maxSeats ||
				previous.credentials.apiKey !== credentials.apiKey ||
				!previous.settings.enabled)
		);
	});
	// A former per-unit snapshot cannot prove the new tier or payment state.
	if (changedTerms.length)
		await db.query(
			`UPDATE public."allauthTenantCustomer" SET "purchasedSeats"=NULL,"reconcileAt"=now(),"leaseId"=NULL,"leaseUntil"=NULL
			WHERE "projectId"=$1 AND provider='stripe' AND status='active' AND product=ANY($2::text[])`,
			[project.id, changedTerms.map((plan) => plan.product)],
		);
	const reporting =
		settings.enabled &&
		settings.provider === "stripe" &&
		(input.revenueReporting ?? Boolean(previous.revenueEnabledAt));
	const revenueEnabledAt = reporting
		? !switching &&
			previous.credentials.apiKey === credentials.apiKey &&
			previous.revenueEnabledAt
			? previous.revenueEnabledAt
			: new Date()
		: null;
	if (!settings.dub.enabled) {
		Reflect.deleteProperty(credentials, "dubToken");
		await db.query(
			`UPDATE public."allauthTenantEvent" SET payload='{}',"completedAt"=now(),"leaseId"=NULL
			WHERE "projectId"=$1 AND kind='lead' AND "completedAt" IS NULL`,
			[project.id],
		);
	}
	const usageKey =
		input.usageKey === "rotate"
			? "aatu_" + randomBytes(32).toString("base64url")
			: null;
	const signingKey =
		usageKey ??
		(switching || input.usageKey === "revoke"
			? undefined
			: previous.signingKey);
	const usageKeyHash = signingKey ? digest(signingKey) : null;
	const version = previous.version + 1;
	const encrypted = sealLegacyUnversionedRecord(
		JSON.stringify({ credentials, signingKey }),
		keyFor(env, project, version),
	);
	await db.query(
		`INSERT INTO public."allauthTenantIntegration" ("projectId",version,settings,credentials,"usageKeyHash","updatedBy","revenueEnabledAt")
		VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT ("projectId") DO UPDATE SET version=$2,settings=$3,credentials=$4,"revenueEnabledAt"=$7,
		"usageKeyHash"=$5,"updatedBy"=$6,"updatedAt"=now()`,
		[
			project.id,
			version,
			JSON.stringify(settings),
			encrypted,
			usageKeyHash,
			actor,
			revenueEnabledAt,
		],
	);
	await db.query(
		`INSERT INTO "${checkedProjectSchema(project.schemaName)}"."allauthEvent" (id,type,outcome,"actorId","targetId","createdAt",metadata)
		VALUES ($1,'configuration.updated','success',$2,$3,now(),$4)`,
		[
			randomUUID(),
			actor,
			project.id,
			JSON.stringify({
				action: "tenant-billing",
				version,
				revenueReporting: reporting,
			}),
		],
	);
	return {
		...(await view(db, env, project, {
			revenueEnabledAt,
			version,
			settings,
			credentials,
			usageKeyHash,
		})),
		...(usageKey ? { usageKey } : {}),
	};
}

export function manageIntegration(request: Request, slug: string) {
	return platformApiRoute(request, async (env) => {
		if (request.method === "PATCH") requireSameOrigin(request, env);
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = await getProject(slug, env);
		const db = projectRegistryPool(env);
		const reader = await requireWorkspaceActor(
			principal,
			project.workspaceId,
			env,
		);
		if (request.method === "GET")
			return json({
				...(await view(
					db,
					env,
					project,
					await readIntegration(db, env, project),
				)),
				canManage: reader.platformAdmin || reader.role === "owner",
			});
		const input = settingsPatch.parse(await consoleBody(request));
		const result = await withProjectSettingsWrite(
			db,
			project.id,
			async (transaction) => {
				const actor = await requireWorkspaceActor(
					principal,
					project.workspaceId,
					env,
					{ database: transaction, lock: true },
				);
				if (!actor.platformAdmin && actor.role !== "owner")
					throw httpError("FORBIDDEN", {
						message: "Only owners can change payment and conversion settings.",
					});
				return updateIntegration(
					transaction,
					env,
					project,
					principal.user.id,
					input,
				);
			},
		);
		return json(result);
	});
}
