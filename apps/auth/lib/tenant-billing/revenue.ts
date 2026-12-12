import { randomUUID } from "node:crypto";
import Stripe from "@allauth/stripe-client";
import { httpError } from "../http-error";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { ActiveIntegration, Binding } from "./configuration";
import { digest } from "./configuration";
import { fields, identifier } from "./provider";

const refundTypes = new Set([
	"refund.created",
	"refund.updated",
	"refund.failed",
]);
const failed = () =>
	httpError("BAD_GATEWAY", {
		message:
			"Stripe revenue reconciliation is incomplete. Retry this delivery.",
	});
const validAmount = (value: unknown): value is number =>
	typeof value === "number" && Number.isSafeInteger(value) && value > 0;
function occurredAt(value: unknown) {
	if (!validAmount(value) || value > Math.floor(Date.now() / 1000) + 300)
		throw failed();
	return new Date(value * 1000);
}

function trigger(raw: string) {
	const event = fields(JSON.parse(raw));
	if (
		event.account ||
		event.context ||
		event.object !== "event" ||
		!identifier(event.id)
	)
		return;
	const object = fields(fields(event.data).object);
	const id = identifier(object.id);
	if (!id || typeof event.type !== "string") return;
	const payment = fields(object.payment);
	const receipt =
		event.type === "invoice_payment.paid" &&
		object.object === "invoice_payment" &&
		payment.type === "payment_intent";
	const refund = refundTypes.has(event.type) && object.object === "refund";
	if (!receipt && !refund) return;
	const intent = identifier(
		receipt ? payment.payment_intent : object.payment_intent,
	);
	if (!intent?.match(/^pi_[a-zA-Z0-9]+$/)) return;
	return { intent, receipt, id };
}

async function readPayment(
	stripe: Stripe,
	signal: NonNullable<ReturnType<typeof trigger>>,
	live: boolean,
) {
	const list = await stripe.invoicePayments
		.list({
			payment: { type: "payment_intent", payment_intent: signal.intent },
			status: "paid",
			limit: 2,
			expand: ["data.invoice", "data.payment.payment_intent"],
		})
		.catch(() => {
			throw failed();
		});
	// A shared or partially allocated PaymentIntent cannot safely attribute its refunds.
	if (list.has_more !== false || list.data.length !== 1) return;
	const payment = list.data[0]!;
	if (
		payment.object !== "invoice_payment" ||
		payment.status !== "paid" ||
		payment.livemode !== live ||
		(signal.receipt && payment.id !== signal.id) ||
		payment.payment.type !== "payment_intent"
	)
		return;
	const invoice = payment.invoice;
	const intent = payment.payment.payment_intent;
	if (
		!invoice ||
		typeof invoice === "string" ||
		"deleted" in invoice ||
		!intent ||
		typeof intent === "string"
	)
		throw failed();
	const amount = payment.amount_paid;
	const customer = identifier(invoice.customer);
	const parent = invoice.parent;
	if (
		invoice.object !== "invoice" ||
		invoice.livemode !== live ||
		!customer ||
		parent?.type !== "subscription_details" ||
		!identifier(parent.subscription_details?.subscription) ||
		intent.object !== "payment_intent" ||
		intent.id !== signal.intent ||
		intent.livemode !== live ||
		intent.status !== "succeeded" ||
		identifier(intent.customer) !== customer ||
		!validAmount(amount) ||
		intent.amount_received !== amount ||
		!/^[a-z]{3}$/.test(payment.currency) ||
		payment.currency !== intent.currency ||
		payment.currency !== invoice.currency
	)
		return;
	const reference = identifier(
		parent.subscription_details?.metadata?.allauth_reference,
	);
	if (!reference || !/^aa_[0-9a-f]{40}$/.test(reference)) return;
	return {
		amount,
		customer,
		reference,
		currency: payment.currency,
		paidAt: occurredAt(payment.status_transitions.paid_at),
	};
}

async function readRefunds(
	stripe: Stripe,
	signal: NonNullable<ReturnType<typeof trigger>>,
	amount: number,
	currency: string,
) {
	const refunds = await stripe.refunds
		.list({ payment_intent: signal.intent, limit: 100 })
		.catch(() => {
			throw failed();
		});
	if (refunds.has_more !== false) throw failed();
	const seen = new Set<string>();
	const succeeded: { amount: number; createdAt: string }[] = [];
	let pending = 0;
	let total = 0;
	for (const refund of refunds.data) {
		if (
			refund.object !== "refund" ||
			!identifier(refund.id) ||
			seen.has(refund.id) ||
			identifier(refund.payment_intent) !== signal.intent ||
			refund.currency !== currency ||
			!validAmount(refund.amount)
		)
			throw failed();
		seen.add(refund.id);
		switch (refund.status) {
			case "succeeded":
				total += refund.amount;
				if (total > amount) throw failed();
				succeeded.push({
					amount: refund.amount,
					createdAt: occurredAt(refund.created).toISOString(),
				});
				break;
			case "pending":
			case "requires_action":
				pending++;
				break;
			case "failed":
			case "canceled":
				break;
			default:
				throw failed();
		}
	}
	if (!signal.receipt && !seen.has(signal.id)) throw failed();
	return { succeeded, pending };
}

/** After signature and environment verification, use only provider reads for amounts. Never grant access. */
export async function reconcileRevenue(
	db: WorkspaceDatabase,
	project: Binding,
	config: ActiveIntegration,
	raw: string,
) {
	if (config.provider !== "stripe" || !config.revenueEnabledAt) return;
	const signal = trigger(raw);
	if (!signal) return;
	const refresh = randomUUID();
	const key = [
		project.id,
		config.revenueEnabledAt,
		config.live,
		digest(signal.intent),
		refresh,
	];
	// A failed provider read must hide the previously reported amount until a retry succeeds.
	const previous = await db.query(
		`
		UPDATE public."allauthTenantRevenue" SET "refreshId"=$5 WHERE "projectId"=$1 AND "enabledAt"=$2
		AND live=$3 AND "paymentHash"=$4 AND EXISTS (SELECT 1 FROM public."allauthTenantIntegration"
			WHERE "projectId"=$1 AND "revenueEnabledAt"=$2 AND version=$6)
	`,
		[...key, config.version],
	);
	const stripe = new Stripe(config.apiKey, {
		maxNetworkRetries: 0,
		timeout: 4000,
		telemetry: false,
		httpClient: Stripe.createFetchHttpClient(),
	});
	const payment = await readPayment(stripe, signal, config.live);
	if (!payment && previous.rowCount) throw failed();
	if (!payment) return;
	// Claim each refresh before fetching refunds. A late older response cannot replace newer provider data.
	const claim = await db.query(
		`
		INSERT INTO public."allauthTenantRevenue" AS r
			("projectId","enabledAt",live,"paymentHash","refreshId",currency,amount,"paidAt")
		SELECT c."projectId",$2,$3,$4,$5,$6,$7,$8
		FROM public."allauthTenantCustomer" c JOIN public."allauthTenantIntegration" i USING ("projectId")
		WHERE c."projectId"=$1 AND c.provider='stripe' AND c."customerId"=$9 AND c.reference=$10
			AND i."revenueEnabledAt"=$2 AND i.version=$11 AND i.settings->>'provider'='stripe' AND i.settings->>'enabled'='true'
		ON CONFLICT ("projectId","enabledAt",live,"paymentHash") DO UPDATE SET "refreshId"=excluded."refreshId"
		WHERE r.amount=excluded.amount AND r.currency=excluded.currency AND r."paidAt"=excluded."paidAt"
	`,
		[
			...key,
			payment.currency.toUpperCase(),
			payment.amount,
			payment.paidAt,
			payment.customer,
			payment.reference,
			config.version,
		],
	);
	if (!claim.rowCount) {
		if (previous.rowCount) throw failed();
		return;
	}
	const refunds = await readRefunds(
		stripe,
		signal,
		payment.amount,
		payment.currency,
	);
	await db.query(
		`
		UPDATE public."allauthTenantRevenue" SET refunds=$6::jsonb,pending=$7,"refreshId"=NULL,"checkedAt"=clock_timestamp()
		WHERE "projectId"=$1 AND "enabledAt"=$2 AND live=$3 AND "paymentHash"=$4 AND "refreshId"=$5
	`,
		[...key, JSON.stringify(refunds.succeeded), refunds.pending],
	);
}
