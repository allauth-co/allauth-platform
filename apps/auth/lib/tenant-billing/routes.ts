import { createHmac, timingSafeEqual } from "node:crypto";
import * as z from "zod";
import { apiResponse, json } from "../api";
import type { AuthEngine } from "../auth-engine";
import { getAuthEnvironment } from "../auth-environment";
import type { AuthEnvironment } from "../configuration";
import { rolesInclude } from "../configuration";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import { verifiedProjectRequest } from "../projects/proxy";
import { getProject, projectRegistryPool } from "../projects/registry";
import { withResolvedProjectAuthEngine } from "../projects/runtime";
import { consumeProxySessionCheck } from "../projects/session-introspection-admission";
import { checkedProjectSchema } from "../projects/validation";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { ActiveIntegration, Binding } from "./configuration";
import {
	activate,
	customerReference,
	digest,
	readIntegration,
} from "./configuration";
import { checkout, customerState, enqueue, getCustomer } from "./jobs";
import { boundedPayload } from "./payload";
import type { Customer } from "./provider";
import { checkFeature, openPortal, previewSeatIncrease } from "./provider";
import { code, meterProviders } from "./settings";

const subjectId = z.string().min(1).max(160);
const scope = { organizationId: subjectId.optional() };
const browserInput = z.discriminatedUnion("action", [
	z.strictObject({ ...scope, action: z.literal("state") }),
	z.strictObject({ ...scope, action: z.literal("refresh") }),
	z.strictObject({ ...scope, action: z.literal("portal") }),
	z.strictObject({ ...scope, action: z.literal("checkout"), plan: code }),
	z.strictObject({
		action: z.literal("previewSeats"),
		organizationId: subjectId,
	}),
	z.strictObject({ ...scope, action: z.literal("check"), feature: code }),
	z.strictObject({
		action: z.literal("lead"),
		clickId: z.string().regex(/^[A-Za-z0-9_-]{1,200}$/),
		consent: z.literal(true),
	}),
]);
const subject = z.union([
	z.strictObject({ userId: subjectId }),
	z.strictObject({ organizationId: subjectId }),
]);
const serverInput = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("access"), subject }),
	z.strictObject({ action: z.literal("check"), subject, feature: code }),
	z
		.strictObject({
			action: z.literal("guard"),
			subject,
			plan: code.optional(),
			entitlement: code.optional(),
			minimumSeats: z.int().min(1).max(1_000_000).optional(),
		})
		.refine(
			(input) => !!(input.plan || input.entitlement || input.minimumSeats),
		),
	z.strictObject({
		action: z.enum(["usage", "seats"]),
		subject,
		feature: code,
		value: z.number().int().min(0).max(1_000_000_000),
		idempotencyKey: code,
	}),
]);
const encoder = new TextEncoder();

async function seatCount(
	db: WorkspaceDatabase,
	project: Binding,
	config: ActiveIntegration,
	organizationId?: string,
) {
	if (!organizationId || !config.settings.plans.some((plan) => plan.perSeat))
		return undefined;
	const schema = checkedProjectSchema(project.schemaName);
	const result = await db.query<{ seats: number }>(
		`SELECT count(DISTINCT "userId")::int AS seats FROM "${schema}".member WHERE "organizationId"=$1`,
		[organizationId],
	);
	return result.rows[0]!.seats;
}

function featureResult(
	config: ActiveIntegration,
	account: Customer | undefined,
	state: ReturnType<typeof customerState>,
	feature: string,
) {
	if (!account || !state.active) return { allowed: false };
	if (
		config.settings.plans.some((plan) => plan.entitlements?.includes(feature))
	)
		return { allowed: state.entitlements?.includes(feature) === true };
	return checkFeature(config, account, feature);
}

/** Only the signed SDK proxy and verified hosted accounts gateway call this handler. */
export async function tenantCustomerRequest(
	request: Request,
	engine: Pick<AuthEngine, "readPrincipal">,
	env: AuthEnvironment,
	project: Binding,
) {
	if (request.headers.has("authorization") || request.method !== "POST")
		throw httpError("FORBIDDEN");
	const input = browserInput.parse(await consoleBody(request));
	const db = projectRegistryPool(env);
	const schema = checkedProjectSchema(project.schemaName);
	const organizationId =
		input.action === "lead" ? undefined : input.organizationId;

	async function authorize() {
		const principal = await engine.readPrincipal(request.headers);
		if (
			!principal ||
			principal.session.impersonatedBy ||
			!principal.user.emailVerified ||
			principal.user.banned
		)
			throw httpError("FORBIDDEN", {
				message: "A verified user session is required.",
			});
		if (!organizationId) return { principal, canManage: true };
		const membership = (
			await db.query<{ role: string }>(
				`SELECT role FROM "${schema}".member WHERE "userId"=$1 AND "organizationId"=$2`,
				[principal.user.id, organizationId],
			)
		).rows[0];
		if (!membership) throw httpError("FORBIDDEN");
		const canManage = rolesInclude(membership.role, "owner");
		if (!canManage && input.action !== "state" && input.action !== "check")
			throw httpError("FORBIDDEN", {
				message: "Only organization owners can manage billing.",
			});
		return { principal, canManage };
	}

	const { principal, canManage } = await authorize();
	const { user } = principal;
	const reference = customerReference(
		project,
		organizationId ? { organizationId } : { userId: user.id },
	);
	const rateKey =
		"tenant-billing:" + digest(JSON.stringify([project.id, user.id]));
	if (
		!(await consumeProxySessionCheck(db, rateKey, { window: 60, max: 30 }))
			.allowed
	)
		throw httpError("TOO_MANY_REQUESTS");
	const integration = await readIntegration(db, env, project);
	if (input.action === "lead") {
		if (!integration.settings.dub.enabled) throw httpError("NOT_FOUND");
		const recent = await db.query(
			`SELECT 1 FROM "${schema}"."user" WHERE id=$1 AND "createdAt">now()-interval '24 hours'`,
			[user.id],
		);
		if (!recent.rowCount) throw httpError("FORBIDDEN");
		return json(
			await enqueue(
				db,
				project,
				{
					provider: "dub",
					kind: "lead",
					id: "signup",
					reference,
					payload: {
						clickId: input.clickId,
						event: integration.settings.dub.event,
					},
				},
				integration.version,
			),
			202,
		);
	}
	const settings = integration.settings;
	if (
		!settings.enabled ||
		settings.scope === (organizationId ? "user" : "organization")
	) {
		if (input.action === "state") return json({ enabled: false });
		throw httpError("NOT_FOUND");
	}
	const config = activate(integration, project);
	const account = await getCustomer(db, project, config.provider, reference);
	const seats = await seatCount(db, project, config, organizationId);
	const state = customerState(config, account, canManage, seats);
	if (input.action === "state") return json(state);
	if (input.action === "refresh") {
		await db.query(
			`UPDATE public."allauthTenantCustomer" SET "reconcileAt"=now()
			WHERE "projectId"=$1 AND provider=$2 AND reference=$3 AND ("checkedAt" IS NULL OR "checkedAt"<now()-interval '30 seconds')`,
			[project.id, config.provider, reference],
		);
		return json(state, 202);
	}
	let result: unknown;
	if (input.action === "checkout") {
		const plan = settings.plans.find((item) => item.code === input.plan);
		if (!plan) throw httpError("BAD_REQUEST");
		result = await checkout(
			db,
			project,
			config,
			reference,
			plan.product,
			user.email,
			seats,
		);
	} else if (input.action === "previewSeats") {
		const plan = settings.plans.find(
			(item) => item.product === account?.product,
		);
		if (!state.canPreviewSeats || !account || !plan || !seats)
			throw httpError("CONFLICT");
		result = await previewSeatIncrease(config, account, plan, seats);
		const current = await getCustomer(db, project, config.provider, reference);
		if (
			!customerState(config, current, canManage, seats).canPreviewSeats ||
			current?.checkedAt?.valueOf() !== account.checkedAt?.valueOf() ||
			current?.customerId !== account.customerId ||
			current?.product !== account.product ||
			current?.purchasedSeats !== account.purchasedSeats ||
			current?.subscriptionId !== account.subscriptionId ||
			(await seatCount(db, project, config, organizationId)) !== seats
		)
			throw httpError("CONFLICT");
	} else if (input.action === "portal") {
		if (!state.canOpenPortal || !account) throw httpError("CONFLICT");
		result = {
			url: await openPortal(config, account, project.primaryOrigin + "/"),
		};
	} else {
		result = await featureResult(config, account, state, input.feature);
	}
	const confirmed = await authorize();
	if (
		confirmed.principal.session.id !== principal.session.id ||
		(await readIntegration(db, env, project)).version !== integration.version
	)
		throw httpError("CONFLICT");
	return json(result);
}

export function signedTenantRequest(request: Request, slug: string) {
	return apiResponse(async () => {
		if (
			!request.headers.has("allauth-proxy-signature") ||
			request.headers.has("authorization")
		)
			throw httpError("FORBIDDEN");
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		const verified = await verifiedProjectRequest(request, project, env, {
			consumeBody: true,
		});
		if (
			verified.headers.get("origin") !==
			request.headers.get("allauth-proxy-origin")
		)
			throw httpError("FORBIDDEN");
		return withResolvedProjectAuthEngine(
			project,
			({ engine }) => tenantCustomerRequest(verified, engine, env, project),
			env,
		);
	});
}

/** This API is intentionally outside all browser SDK proxy routes. */
export async function usageRequest(
	request: Request,
	env: AuthEnvironment,
	project: Binding,
) {
	const timestamp = request.headers.get("x-allauth-usage-timestamp") ?? "";
	const signature = request.headers.get("x-allauth-usage-signature") ?? "";
	const url = new URL(request.url);
	if (
		request.method !== "POST" ||
		url.search ||
		request.headers.has("origin") ||
		request.headers.has("cookie") ||
		!/^\d{10}$/.test(timestamp) ||
		Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 ||
		!/^[0-9a-f]{64}$/.test(signature)
	)
		throw httpError("FORBIDDEN");
	const db = projectRegistryPool(env);
	const integration = await readIntegration(db, env, project);
	if (
		!integration.signingKey ||
		integration.usageKeyHash !== digest(integration.signingKey)
	)
		throw httpError("FORBIDDEN");
	const raw = await boundedPayload(request, 16384);
	const message = [timestamp, "POST", url.pathname, digest(raw)].join("\n");
	const expected = createHmac("sha256", integration.signingKey)
		.update(message)
		.digest("hex");
	if (!timingSafeEqual(encoder.encode(expected), encoder.encode(signature)))
		throw httpError("FORBIDDEN");
	if (
		!(
			await consumeProxySessionCheck(db, "tenant-meter:" + project.id, {
				max: 1200,
				window: 60,
			})
		).allowed
	)
		throw httpError("TOO_MANY_REQUESTS");
	const config = activate(integration, project);
	const input = serverInput.parse(
		await consoleBody(
			new Request(request.url, {
				method: "POST",
				headers: request.headers,
				body: raw,
			}),
		),
	);
	const organizationId =
		"organizationId" in input.subject
			? input.subject.organizationId
			: undefined;
	if (config.settings.scope === (organizationId ? "user" : "organization"))
		throw httpError("FORBIDDEN");
	const reference = customerReference(project, input.subject);
	const account = await getCustomer(db, project, config.provider, reference);
	const seats = await seatCount(db, project, config, organizationId);
	const state = customerState(config, account, false, seats);
	if (input.action === "access") return json(state);
	if (input.action === "guard")
		return json({
			allowed:
				state.active &&
				(!input.plan || input.plan === state.plan) &&
				(!input.entitlement ||
					state.entitlements?.includes(input.entitlement) === true) &&
				(!input.minimumSeats ||
					((state.purchasedSeats ?? 0) >= input.minimumSeats &&
						(!state.seatLimit || input.minimumSeats <= state.seatLimit))),
		});
	if (input.action === "check")
		return json(await featureResult(config, account, state, input.feature));
	if (!account || !state.active || !account.customerId)
		throw httpError("CONFLICT", {
			message: "A current subscription is required.",
		});
	if (
		!meterProviders.includes(config.provider) ||
		!config.settings.features.includes(input.feature) ||
		(input.action === "seats" && config.provider !== "commet") ||
		(input.action === "usage" && input.value === 0)
	)
		throw httpError("BAD_REQUEST");
	return json(
		await enqueue(
			db,
			project,
			{
				provider: config.provider,
				kind: input.action,
				id: input.idempotencyKey,
				reference,
				payload: { feature: input.feature, value: input.value },
			},
			integration.version,
		),
		202,
	);
}

export function serverTenantRequest(request: Request, slug: string) {
	return apiResponse(async () => {
		const env = await getAuthEnvironment();
		return usageRequest(request, env, await getProject(slug, env));
	});
}
