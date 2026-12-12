import { randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { withProjectSettingsWrite } from "../auth-policy/serialization";
import type { AuthEnvironment } from "../configuration";
import { httpError } from "../http-error";
import { projectRegistryPool } from "../projects/registry";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { ActiveIntegration, Binding } from "./configuration";
import { activate, digest, readIntegration } from "./configuration";
import type { Customer } from "./provider";
import {
	introductoryTrial,
	reconcile,
	sendMeter,
	startCheckout,
	trackLead,
} from "./provider";
import { checkoutSeats, hasSeatTerms } from "./settings";

export async function getCustomer(
	db: WorkspaceDatabase,
	project: Binding,
	provider: string,
	reference: string,
) {
	return (
		await db.query<Customer>(
			`SELECT * FROM public."allauthTenantCustomer"
		WHERE "projectId"=$1 AND provider=$2 AND reference=$3`,
			[project.id, provider, reference],
		)
	).rows[0];
}

function enrolled(account: Customer) {
	return (
		account.status === "active" &&
		(!account.trialEnd || account.trialEnd.valueOf() > Date.now()) &&
		(!account.periodEnd || account.periodEnd.valueOf() > Date.now())
	);
}

export function customerState(
	config: ActiveIntegration,
	account: Customer | undefined,
	canManage: boolean,
	requiredSeats?: number,
) {
	const { plans } = config.settings;
	const current =
		account && plans.find((plan) => plan.product === account.product);
	const pending =
		!!account?.checkoutUntil && account.checkoutUntil.valueOf() > Date.now();
	const stale =
		!!account &&
		(!account.checkedAt || Date.now() - account.checkedAt.valueOf() >= 3600000);
	const currentSubscription =
		!!account && !!current && !stale && enrolled(account);
	const exceedsLimit =
		!!current?.maxSeats && !!requiredSeats && requiredSeats > current.maxSeats;
	const covered =
		!current?.perSeat ||
		(!!requiredSeats &&
			requiredSeats > 0 &&
			!!account?.purchasedSeats &&
			account.purchasedSeats >= requiredSeats);
	const active = currentSubscription && covered && !exceedsLimit;
	const mayCheckout =
		canManage &&
		!pending &&
		!stale &&
		(!account || ["none", "canceled", "expired"].includes(account.status));
	const availablePlans = mayCheckout
		? plans.filter(
				(plan) => !hasSeatTerms(plan) || !!checkoutSeats(plan, requiredSeats),
			)
		: plans;
	const canCheckout = mayCheckout && availablePlans.length > 0;
	let status = account?.status ?? "none";
	if ((currentSubscription && exceedsLimit) || (mayCheckout && !canCheckout))
		status = "seat_limit_exceeded";
	else if (
		currentSubscription &&
		hasSeatTerms(current) &&
		!account.purchasedSeats
	)
		status = "seat_verification_pending";
	else if (currentSubscription && !covered) status = "insufficient_seats";
	else if (pending && !active) status = "pending";
	else if (stale) status = "stale";
	else if (account?.status === "active" && !active)
		status = current ? "expired" : "unmapped";
	const canPreviewSeats =
		canManage &&
		currentSubscription &&
		hasSeatTerms(current) &&
		!config.live &&
		!account.trialEnd &&
		!!account.purchasedSeats &&
		status === "insufficient_seats";
	const hasEntitlements = plans.some((plan) => plan.entitlements?.length);
	return {
		enabled: true,
		active,
		canManage,
		plans: availablePlans.map((plan) => {
			const trialDays = canCheckout && introductoryTrial(plan, account);
			const seats = plan.perSeat && checkoutSeats(plan, requiredSeats);
			const suffix = [
				...(trialDays ? [trialDays + "-day trial"] : []),
				...(plan.includedSeats ? [plan.includedSeats + " included"] : []),
				...(plan.maxSeats ? ["limit " + plan.maxSeats] : []),
				...(seats && canCheckout
					? [seats + (seats === 1 ? " seat" : " seats")]
					: []),
			];
			return {
				code: plan.code,
				label: [plan.label, ...suffix].join(" · "),
				...(trialDays && { trialDays }),
				...(plan.perSeat && { perSeat: true }),
				...(plan.includedSeats && { includedSeats: plan.includedSeats }),
				...(plan.maxSeats && { maxSeats: plan.maxSeats }),
				...(plan.entitlements?.length && { entitlements: plan.entitlements }),
			};
		}),
		...(hasEntitlements && {
			entitlements: active ? (current.entitlements ?? []) : [],
		}),
		...(requiredSeats !== undefined && {
			requiredSeats,
			purchasedSeats: current?.perSeat
				? (account?.purchasedSeats ?? null)
				: null,
		}),
		...(account?.trialEnd && { trialEnd: account.trialEnd.toISOString() }),
		...(current?.maxSeats && { seatLimit: current.maxSeats }),
		...(canPreviewSeats && { canPreviewSeats: true }),
		plan: active ? current.code : null,
		status,
		canCheckout,
		canOpenPortal: canManage && !!account?.customerId && !!account.checkedAt,
		periodEnd: account?.periodEnd?.toISOString() ?? null,
		checkedAt: account?.checkedAt?.toISOString() ?? null,
	};
}

/** Take the same settings lock as provider changes, then release it before calling the provider. */
export async function checkout(
	db: Pool,
	project: Binding,
	config: ActiveIntegration,
	reference: string,
	product: string,
	email: string,
	requiredSeats?: number,
) {
	const lease = randomUUID();
	const ids = [project.id, config.provider, reference, lease];
	const account = await withProjectSettingsWrite(db, project.id, async (tx) => {
		const claimed = (
			await tx.query<Customer>(
				`INSERT INTO public."allauthTenantCustomer" AS c
		("projectId",provider,reference,"leaseId","leaseUntil")
		SELECT $1,$2,$3,$4::uuid,now()+interval '60 seconds' FROM public."allauthTenantIntegration"
		WHERE "projectId"=$1 AND version=$5
		ON CONFLICT ("projectId",provider,reference) DO UPDATE SET "leaseId"=$4,"leaseUntil"=now()+interval '60 seconds'
		WHERE (c."leaseUntil" IS NULL OR c."leaseUntil"<=now()) AND
			(c."checkoutUntil" IS NULL OR c."checkoutUntil"<=now()) AND c.status IN ('none','canceled','expired')
			AND c."checkedAt" > now()-interval '1 hour'
		RETURNING *`,
				[...ids, config.version],
			)
		).rows[0];
		if (!claimed)
			throw httpError("CONFLICT", {
				message:
					"A checkout or subscription already exists, or settings changed. Refresh billing before trying again.",
			});
		return claimed;
	});
	try {
		const result = await startCheckout(
			config,
			account,
			product,
			email,
			project.primaryOrigin + "/",
			lease,
			requiredSeats,
		);
		const saved = await db.query(
			`UPDATE public."allauthTenantCustomer" SET
			"customerId"=$5,"checkoutId"=$6,"subscriptionId"=$7,
			"trialEnd"=NULL,"purchasedSeats"=NULL,"periodEnd"=NULL,
			"checkoutUntil"=now()+interval '24 hours',status='pending',product=NULL,"checkedAt"=NULL,
			"leaseId"=NULL,"leaseUntil"=NULL,"reconcileAt"=now()
			WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND "leaseId"=$4`,
			[...ids, result.customerId, result.checkoutId, result.subscriptionId],
		);
		if (!saved.rowCount) throw httpError("CONFLICT");
		return { url: result.url };
	} catch (error) {
		// A newly claimed Stripe checkout has no remote state to poll if the
		// price or customer was rejected. Release only our own empty reservation.
		if (config.provider === "stripe" && account.status === "pending") {
			await db.query(
				`DELETE FROM public."allauthTenantCustomer"
				WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND "leaseId"=$4
				AND status='pending' AND "customerId" IS NULL AND "checkoutId" IS NULL
				AND "subscriptionId" IS NULL AND "checkedAt" IS NULL`,
				ids,
			);
			throw error;
		}
		await db.query(
			`UPDATE public."allauthTenantCustomer" SET "leaseId"=NULL,"leaseUntil"=NULL,
		status=CASE WHEN status='pending' AND "customerId" IS NULL THEN 'none' ELSE status END,
		"checkedAt"=coalesce("checkedAt",now()),"reconcileAt"=now()+interval '5 minutes'
		WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND "leaseId"=$4`,
			ids,
		);
		throw error;
	}
}

interface EventInput {
	provider: string;
	kind: "lead" | "usage" | "seats";
	id: string;
	reference: string;
	payload: Record<string, unknown>;
}
/** Project- and subject-specific idempotency survives process restarts. */
export async function enqueue(
	db: WorkspaceDatabase,
	project: Binding,
	input: EventInput,
	version: number,
) {
	const id = digest(JSON.stringify([input.kind, input.reference, input.id]));
	const result = await db.query(
		`INSERT INTO public."allauthTenantEvent" ("projectId",provider,id,kind,reference,payload)
		SELECT $1,$2,$3,$4,$5,$6::jsonb FROM public."allauthTenantIntegration" WHERE "projectId"=$1 AND version=$7
		ON CONFLICT DO NOTHING`,
		[
			project.id,
			input.provider,
			id,
			input.kind,
			input.reference,
			JSON.stringify(input.payload),
			version,
		],
	);
	if (!result.rowCount) {
		const duplicate = await db.query(
			`SELECT 1 FROM public."allauthTenantEvent" WHERE "projectId"=$1 AND provider=$2 AND id=$3`,
			[project.id, input.provider, id],
		);
		if (!duplicate.rowCount) throw httpError("CONFLICT");
	}
	return { queued: !!result.rowCount };
}

interface Claimed {
	projectId: string;
	provider: string;
	reference: string;
	leaseId: string;
}
interface Delivery extends Claimed {
	id: string;
	kind: "lead" | "usage" | "seats";
	payload: Record<string, unknown>;
}

async function jobConfig(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	row: Claimed,
) {
	const project = (
		await db.query<Binding>(
			'SELECT id,slug,environment,"workspaceId","schemaName","primaryOrigin" FROM public."allauthProject" WHERE id=$1',
			[row.projectId],
		)
	).rows[0];
	if (!project) throw httpError("NOT_FOUND");
	const config = await readIntegration(db, env, project);
	if (
		row.provider === "dub"
			? !config.settings.dub.enabled
			: config.settings.provider !== row.provider || !config.settings.enabled
	)
		throw httpError("CONFLICT");
	return { project, config };
}

async function syncCustomer(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	row: Claimed & Customer,
) {
	const ids = [row.projectId, row.provider, row.reference, row.leaseId];
	try {
		const { config, project } = await jobConfig(db, env, row);
		const current = await reconcile(activate(config, project), row);
		await db.query(
			`UPDATE public."allauthTenantCustomer" SET
			"customerId"=$5,"subscriptionId"=$6,product=$7,status=$8,"periodEnd"=$9,"checkedAt"=now(),
			"trialEnd"=$11,"purchasedSeats"=$12,
			"leaseId"=NULL,"leaseUntil"=NULL,
			"checkoutUntil"=CASE WHEN $8='none' THEN "checkoutUntil" ELSE NULL END,
			"reconcileAt"=least("reconcileAt",now()+CASE WHEN $8='none' AND "checkoutUntil">now() THEN interval '2 minutes'
				WHEN $8 IN ('none','canceled','expired') THEN interval '45 minutes' ELSE interval '15 minutes' END)
			WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND "leaseId"=$4
			AND EXISTS (SELECT 1 FROM public."allauthTenantIntegration" WHERE "projectId"=$1 AND version=$10)`,
			[
				...ids,
				current.customerId,
				current.subscriptionId,
				current.product,
				current.status,
				current.periodEnd,
				config.version,
				current.trialEnd ?? null,
				current.purchasedSeats ?? null,
			],
		);
	} catch {
		await db.query(
			`UPDATE public."allauthTenantCustomer" SET "leaseId"=NULL,"leaseUntil"=NULL,
			"reconcileAt"=now()+interval '3 minutes' WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND "leaseId"=$4`,
			ids,
		);
	}
}

async function deliver(
	db: WorkspaceDatabase,
	env: AuthEnvironment,
	row: Delivery,
) {
	const ids = [row.projectId, row.provider, row.id, row.leaseId];
	try {
		const { project, config } = await jobConfig(db, env, row);
		const { clickId, event, feature, value } = row.payload;
		if (row.kind === "lead") {
			if (
				row.provider !== "dub" ||
				!config.credentials.dubToken ||
				typeof clickId !== "string" ||
				typeof event !== "string"
			)
				throw httpError("CONFLICT");
			await trackLead(
				config.credentials.dubToken,
				row.reference,
				event,
				clickId,
			);
		} else {
			const account = await getCustomer(
				db,
				project,
				row.provider,
				row.reference,
			);
			if (!account || typeof feature !== "string" || typeof value !== "number")
				throw httpError("CONFLICT");
			await sendMeter(
				activate(config, project),
				account,
				{ feature, value, seats: row.kind === "seats" },
				row.id,
			);
		}
		await db.query(
			`UPDATE public."allauthTenantEvent" SET "completedAt"=now(),payload='{}',"leaseId"=NULL
			WHERE "projectId"=$1 AND provider=$2 AND id=$3 AND "leaseId"=$4`,
			ids,
		);
	} catch {
		await db.query(
			`UPDATE public."allauthTenantEvent" SET "leaseId"=NULL,"availableAt"=now()+interval '30 seconds'*power(2,attempts),
			payload=CASE WHEN attempts>=8 THEN '{}'::jsonb ELSE payload END
			WHERE "projectId"=$1 AND provider=$2 AND id=$3 AND "leaseId"=$4`,
			ids,
		);
	}
}

/** Durable claims expire after crashes. Provider calls never hold database connections or transaction locks. */
export async function processTenantBillingJobs(
	environment: AuthEnvironment,
	db: WorkspaceDatabase = projectRegistryPool(environment),
) {
	const customers = await db.query<Claimed & Customer>(`WITH due AS (
		SELECT c."projectId",c.provider,c.reference FROM public."allauthTenantCustomer" c
		JOIN public."allauthTenantIntegration" i USING ("projectId")
		WHERE c."reconcileAt"<=now() AND (c."leaseUntil" IS NULL OR c."leaseUntil"<=now())
			AND i.settings->>'provider'=c.provider AND i.settings->>'enabled'='true'
		ORDER BY c."reconcileAt" LIMIT 8 FOR UPDATE OF c SKIP LOCKED)
		UPDATE public."allauthTenantCustomer" c SET "leaseId"=gen_random_uuid(),"leaseUntil"=now()+interval '60 seconds',
			"reconcileAt"=now()+interval '45 minutes'
		FROM due WHERE c."projectId"=due."projectId" AND c.provider=due.provider AND c.reference=due.reference RETURNING c.*`);
	const events = await db.query<Delivery>(`WITH due AS (
		SELECT e."projectId",e.provider,e.id FROM public."allauthTenantEvent" e JOIN public."allauthTenantIntegration" i USING ("projectId")
		WHERE e."availableAt"<=now() AND e."completedAt" IS NULL AND e.attempts<8
		AND ((e.provider='dub' AND i.settings->'dub'->>'enabled'='true') OR
			(e.provider=i.settings->>'provider' AND i.settings->>'enabled'='true'))
		AND (e.kind<>'seats' OR NOT EXISTS (
			SELECT 1 FROM public."allauthTenantEvent" older WHERE older."projectId"=e."projectId"
				AND older.provider=e.provider AND older.kind='seats' AND older.reference=e.reference
				AND older."completedAt" IS NULL AND (older.attempts<8 OR older."leaseId" IS NOT NULL AND older."availableAt">now()) AND (older."createdAt",older.id)<(e."createdAt",e.id)
		))
		ORDER BY e."availableAt" LIMIT 8 FOR UPDATE OF e SKIP LOCKED)
		UPDATE public."allauthTenantEvent" e SET "leaseId"=gen_random_uuid(),"availableAt"=now()+interval '60 seconds',
			attempts=e.attempts+1
		FROM due WHERE e."projectId"=due."projectId" AND e.provider=due.provider AND e.id=due.id RETURNING e.*`);
	await Promise.all([
		...customers.rows.map((row) => syncCustomer(db, environment, row)),
		...events.rows.map((row) => deliver(db, environment, row)),
	]);
	return { customers: customers.rowCount, events: events.rowCount };
}
