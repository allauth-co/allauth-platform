import { httpError } from "../http-error";
import type { ActiveIntegration } from "./configuration";
import { digest } from "./configuration";
import type { SubscriptionPlan } from "./settings";
import { checkoutSeats, hasSeatTerms } from "./settings";

export interface Customer {
	reference: string;
	customerId: string | null;
	subscriptionId: string | null;
	checkoutId: string | null;
	checkoutUntil: Date | null;
	product: string | null;
	periodEnd: Date | null;
	trialEnd?: Date | null;
	purchasedSeats?: number | null;
	status: string;
	checkedAt: Date | null;
}
type Fields = Record<string, unknown>;
export const fields = (value: unknown): Fields =>
	value && typeof value === "object" && !Array.isArray(value)
		? (value as Fields)
		: {};
const list = (value: unknown) =>
	Array.isArray(value) ? value.map(fields) : [];
export const identifier = (value: unknown): string | null => {
	const id = typeof value === "string" ? value : fields(value).id;
	return typeof id === "string" && /^[\w:-][\w.:-]{0,199}$/.test(id)
		? id
		: null;
};
function unavailable(): never {
	throw httpError("BAD_GATEWAY", {
		message:
			"The billing provider did not confirm this request. Check the provider settings and try again.",
	});
}
function required(value: unknown) {
	return identifier(value) ?? unavailable();
}
function timestamp(value: unknown) {
	if (typeof value !== "number" && typeof value !== "string") return null;
	const date = new Date(
		typeof value === "number" && value < 1e12 ? value * 1000 : value,
	);
	return Number.isFinite(date.valueOf()) ? date : null;
}

/** Only provider-hosted checkout and portal pages can be returned to browsers. */
export function destination(config: ActiveIntegration, value: unknown) {
	if (typeof value !== "string") return unavailable();
	const hosts = {
		stripe: ["checkout.stripe.com", "billing.stripe.com"],
		polar: ["polar.sh"],
		autumn: ["checkout.stripe.com", "billing.stripe.com", "useautumn.com"],
		creem: ["creem.io"],
		commet: ["commet.co", "checkout.stripe.com"],
		chargebee: [config.settings.site + ".chargebee.com"],
	};
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return unavailable();
	}
	if (
		url.protocol !== "https:" ||
		url.username ||
		url.password ||
		url.port ||
		!hosts[config.provider].some(
			(host) => url.hostname === host || url.hostname.endsWith("." + host),
		)
	)
		return unavailable();
	return url.href;
}

type RequestOptions = {
	method?: "GET" | "POST" | "PUT";
	body?: Fields;
	key?: string;
	missing?: boolean;
};
function transport(config: ActiveIntegration) {
	const { provider, apiKey, settings, live } = config;
	const base = {
		stripe: "https://api.stripe.com/v1",
		polar: live ? "https://api.polar.sh/v1" : "https://sandbox-api.polar.sh/v1",
		creem: live ? "https://api.creem.io/v1" : "https://test-api.creem.io/v1",
		chargebee: `https://${settings.site}.chargebee.com/api/v2`,
		commet: "https://commet.co/api/v1",
		autumn: "https://api.useautumn.com/v1",
	};
	return async function call(path: string, options: RequestOptions = {}) {
		const headers = new Headers({ accept: "application/json" });
		if (provider === "creem" || provider === "commet")
			headers.set("x-api-key", apiKey);
		else
			headers.set(
				"authorization",
				provider === "chargebee"
					? `Basic ${btoa(apiKey + ":")}`
					: `Bearer ${apiKey}`,
			);
		if (provider === "commet") headers.set("commet-version", "2026-08-27");
		if (provider === "autumn") headers.set("x-api-version", "2.6.0");
		if (
			options.key &&
			["stripe", "commet", "autumn", "chargebee"].includes(provider)
		)
			headers.set(
				provider === "chargebee"
					? "chargebee-idempotency-key"
					: "Idempotency-Key",
				options.key,
			);
		let body: string | undefined;
		if (options.body) {
			const form = provider === "stripe" || provider === "chargebee";
			headers.set(
				"content-type",
				form ? "application/x-www-form-urlencoded" : "application/json",
			);
			body = form
				? new URLSearchParams(
						Object.entries(options.body).map(([k, v]) => [k, String(v)]),
					).toString()
				: JSON.stringify(options.body);
		}
		const response = await fetch(base[provider] + path, {
			method: options.method ?? (body ? "POST" : "GET"),
			headers,
			body,
			redirect: "error",
			cache: "no-store",
			signal: AbortSignal.timeout(5000),
		}).catch(unavailable);
		if (options.missing && response.status === 404) return null;
		const parsed = fields(await response.json().catch(() => null));
		if (
			provider === "autumn" &&
			response.status === 409 &&
			path === "/balances.track" &&
			parsed.code === "duplicate_idempotency_key"
		)
			return {};
		if (!response.ok || !Object.keys(parsed).length || parsed.success === false)
			return unavailable();
		const result =
			provider === "commet" && "data" in parsed ? fields(parsed.data) : parsed;
		if (typeof result.livemode === "boolean" && result.livemode !== live)
			return unavailable();
		return result;
	};
}

/** Only a first checkout for this Stripe billing subject may advertise a trial. */
export function introductoryTrial(plan: SubscriptionPlan, account?: Customer) {
	return account?.checkoutId || account?.customerId || account?.subscriptionId
		? undefined
		: plan.trialDays;
}

function seatPrice(value: unknown) {
	const price = fields(value);
	return (
		price.type === "recurring" &&
		fields(price.recurring).usage_type === "licensed" &&
		price.billing_scheme === "per_unit" &&
		price.transform_quantity === null
	);
}

function sandboxPlan(config: ActiveIntegration, plan: SubscriptionPlan) {
	return (
		config.provider === "stripe" &&
		!config.live &&
		/^(?:sk|rk)_test_/.test(config.apiKey) &&
		config.settings.scope === "organization" &&
		plan.perSeat &&
		hasSeatTerms(plan)
	);
}

/** Match only the graduated, fixed base plus per-seat model documented for the sandbox. */
function includedSeatPrice(price: Fields, included: number) {
	const [base, extra, ...rest] = list(price.tiers);
	return (
		price.type === "recurring" &&
		fields(price.recurring).usage_type === "licensed" &&
		price.billing_scheme === "tiered" &&
		price.tiers_mode === "graduated" &&
		price.transform_quantity === null &&
		!rest.length &&
		base?.up_to === included &&
		base.unit_amount === 0 &&
		(base.unit_amount_decimal == null ||
			Number(base.unit_amount_decimal) === 0) &&
		typeof base.flat_amount === "number" &&
		Number.isSafeInteger(base.flat_amount) &&
		base.flat_amount >= 0 &&
		extra?.up_to === null &&
		typeof extra.unit_amount === "number" &&
		Number.isSafeInteger(extra.unit_amount) &&
		extra.unit_amount > 0 &&
		(extra.flat_amount === null || extra.flat_amount === 0) &&
		(extra.flat_amount_decimal == null ||
			Number(extra.flat_amount_decimal) === 0)
	);
}

async function qualifiedPrice(
	config: ActiveIntegration,
	plan: SubscriptionPlan,
	checkout = false,
) {
	if (hasSeatTerms(plan) && !sandboxPlan(config, plan)) return false;
	const price = await transport(config)(
		"/prices/" +
			encodeURIComponent(plan.product) +
			(plan.includedSeats ? "?expand[0]=tiers" : ""),
	);
	return (
		price?.id === plan.product &&
		(!checkout || price.active === true) &&
		price.livemode === config.live &&
		(plan.includedSeats
			? includedSeatPrice(price, plan.includedSeats)
			: seatPrice(price))
	);
}

function subscriptionInvoice(invoice: Fields) {
	return identifier(
		fields(fields(invoice.parent).subscription_details).subscription ??
			invoice.subscription,
	);
}

/** A paid current invoice line must confirm the same item, price and quantity before expanding capacity. */
async function confirmedSeatQuantity(
	config: ActiveIntegration,
	plan: SubscriptionPlan,
	selected: Fields,
	customerId: string | null,
) {
	const item = fields(selected.item);
	const quantity = item.quantity;
	if (
		!sandboxPlan(config, plan) ||
		!customerId ||
		!selected.single ||
		selected.pending ||
		!identifier(item.id) ||
		typeof quantity !== "number" ||
		!Number.isSafeInteger(quantity) ||
		quantity < 1 ||
		quantity > 1_000_000 ||
		typeof selected.end !== "number" ||
		!Number.isSafeInteger(selected.end) ||
		selected.end >= 1e11 ||
		selected.end <= Date.now() / 1000 ||
		!(await qualifiedPrice(config, plan))
	)
		return null;
	if (selected.status === "trialing" && selected.trialEnd instanceof Date)
		return quantity;
	const id = identifier(selected.invoice);
	if (selected.status !== "active" || !id) return null;
	const invoice = await transport(config)(
		"/invoices/" + encodeURIComponent(id),
	);
	if (
		!invoice ||
		invoice.id !== id ||
		invoice.object !== "invoice" ||
		invoice.livemode !== false ||
		invoice.status !== "paid" ||
		invoice.amount_remaining !== 0 ||
		identifier(invoice.customer) !== customerId ||
		subscriptionInvoice(invoice) !== selected.id
	)
		return null;
	return matchingSeatLine(invoice, item, plan, quantity, selected.end)
		? quantity
		: null;
}

function matchingSeatLine(
	invoice: Fields,
	item: Fields,
	plan: SubscriptionPlan,
	quantity: number,
	end: number,
) {
	const lines = fields(invoice.lines);
	if (lines.has_more !== false) return false;
	return list(lines.data).some((line) => {
		const details = fields(fields(line.parent).subscription_item_details);
		return (
			identifier(details.subscription_item ?? line.subscription_item) ===
				item.id &&
			identifier(
				fields(fields(line.pricing).price_details).price ?? line.price,
			) === plan.product &&
			line.quantity === quantity &&
			(line.quantity_decimal == null ||
				(typeof line.quantity_decimal === "string" &&
					/^\d+(?:\.0+)?$/.test(line.quantity_decimal) &&
					Number(line.quantity_decimal) === quantity)) &&
			fields(line.period).end === end &&
			typeof line.amount === "number" &&
			Number.isSafeInteger(line.amount) &&
			line.amount >= 0
		);
	});
}

/** Preview an immediate sandbox increase for today's membership. Never update a subscription or invoice. */
export async function previewSeatIncrease(
	config: ActiveIntegration,
	account: Customer,
	plan: SubscriptionPlan,
	members: number,
) {
	const target = checkoutSeats(plan, members);
	const { subscriptionId, customerId, purchasedSeats } = account;
	if (
		!sandboxPlan(config, plan) ||
		!target ||
		!purchasedSeats ||
		target <= purchasedSeats ||
		account.product !== plan.product ||
		!subscriptionId ||
		!customerId ||
		account.trialEnd ||
		account.status !== "active"
	)
		throw httpError("CONFLICT");
	const call = transport(config);
	const subscription = await call(
		"/subscriptions/" + encodeURIComponent(required(subscriptionId)),
	);
	const items = fields(subscription?.items);
	const [item, ...others] = list(items.data);
	if (
		!subscription ||
		subscription.id !== subscriptionId ||
		subscription.livemode !== false ||
		identifier(subscription.customer) !== customerId ||
		subscription.status !== "active" ||
		subscription.pending_update ||
		subscription.cancel_at ||
		subscription.cancel_at_period_end ||
		subscription.collection_method !== "charge_automatically" ||
		items.has_more !== false ||
		others.length ||
		!item ||
		item.quantity !== purchasedSeats ||
		typeof item.current_period_end !== "number" ||
		!Number.isSafeInteger(item.current_period_end) ||
		item.current_period_end <= Date.now() / 1000 ||
		account.periodEnd?.valueOf() !== item.current_period_end * 1000 ||
		identifier(item.price) !== plan.product ||
		!identifier(item.id) ||
		!(await qualifiedPrice(config, plan))
	)
		throw httpError("CONFLICT");
	const now = Math.floor(Date.now() / 1000);
	const preview = await call("/invoices/create_preview", {
		body: {
			customer: customerId,
			subscription: subscriptionId,
			"subscription_details[items][0][id]": item.id,
			"subscription_details[items][0][quantity]": target,
			"subscription_details[proration_behavior]": "always_invoice",
			"subscription_details[proration_date]": now,
		},
	});
	if (
		!preview ||
		!identifier(preview.id)?.startsWith("upcoming_in_") ||
		preview.object !== "invoice" ||
		preview.status !== "draft" ||
		preview.livemode !== false ||
		identifier(preview.customer) !== customerId ||
		subscriptionInvoice(preview) !== subscriptionId ||
		typeof preview.currency !== "string" ||
		!/^[a-z]{3}$/.test(preview.currency) ||
		preview.currency !== fields(item.price).currency ||
		typeof preview.amount_due !== "number" ||
		!Number.isSafeInteger(preview.amount_due) ||
		preview.amount_due < 0 ||
		!matchingSeatLine(preview, item, plan, target, item.current_period_end)
	)
		return unavailable();
	return {
		mode: "test",
		previousSeats: purchasedSeats,
		targetSeats: target,
		amountDueMinor: preview.amount_due,
		currency: preview.currency,
		effectiveAt: new Date(now * 1000).toISOString(),
	};
}

/** Create one checkout for an administrator-mapped plan and the selected, locally authorized customer. */
export async function startCheckout(
	config: ActiveIntegration,
	account: Customer,
	product: string,
	email: string,
	returnUrl: string,
	key: string,
	requiredSeats?: number,
) {
	const plan = config.settings.plans.find((item) => item.product === product);
	if (!plan) throw httpError("BAD_REQUEST");
	const call = transport(config);
	const ref = account.reference;
	let customerId = account.customerId;
	let checkoutId: string | null = null;
	let subscriptionId: string | null = null;
	let url: unknown;
	switch (config.provider) {
		case "stripe": {
			const quantity = checkoutSeats(plan, requiredSeats);
			if (
				!quantity ||
				!Number.isSafeInteger(quantity) ||
				quantity < 1 ||
				quantity > 1_000_000
			)
				throw httpError("CONFLICT", {
					message:
						"Check organisation membership and the plan seat limit before starting checkout.",
				});
			if (plan.perSeat) {
				if (!(await qualifiedPrice(config, plan, true)))
					throw httpError("CONFLICT", {
						message:
							"Select an active licensed Stripe price that matches the plan’s seat terms.",
					});
			}
			const trialDays = introductoryTrial(plan, account);
			customerId ??= required(
				(
					await call("/customers", {
						key: "customer-" + ref,
						body: { email, "metadata[allauth_reference]": ref },
					})
				)?.id,
			);
			const result = await call("/checkout/sessions", {
				key,
				body: {
					mode: "subscription",
					customer: customerId,
					"line_items[0][price]": product,
					"line_items[0][quantity]": quantity,
					...(trialDays && {
						"subscription_data[trial_period_days]": trialDays,
						payment_method_collection: "always",
					}),
					success_url: returnUrl,
					cancel_url: returnUrl,
					client_reference_id: ref,
					"subscription_data[metadata][allauth_reference]": ref,
				},
			});
			checkoutId = required(result?.id);
			url = result?.url;
			break;
		}
		case "polar": {
			const result = await call("/checkouts/", {
				body: {
					products: [product],
					external_customer_id: ref,
					customer_email: email,
					success_url: returnUrl,
					return_url: returnUrl,
				},
			});
			checkoutId = required(result?.id);
			url = result?.url;
			break;
		}
		case "chargebee": {
			const result = fields(
				(
					await call("/hosted_pages/checkout_new_for_items", {
						key,
						body: {
							"customer[id]": ref,
							"customer[email]": email,
							"subscription_items[item_price_id][0]": product,
							"subscription_items[quantity][0]": 1,
							redirect_url: returnUrl,
							cancel_url: returnUrl,
						},
					})
				)?.hosted_page,
			);
			customerId = ref;
			checkoutId = required(result.id);
			url = result.url;
			break;
		}
		case "creem": {
			const result = await call("/checkouts", {
				body: {
					product_id: product,
					request_id: key,
					metadata: { allauth_reference: ref },
					customer: customerId ? { id: customerId } : { email },
					success_url: returnUrl,
				},
			});
			checkoutId = required(result?.id);
			url = result?.checkout_url;
			break;
		}
		case "autumn": {
			const result = await call("/billing.attach", {
				key,
				body: {
					customer_id: ref,
					customer_data: { email },
					plan_id: product,
					redirect_mode: "always",
					success_url: returnUrl,
				},
			});
			if (result?.customer_id !== ref && result?.customerId !== ref)
				return unavailable();
			customerId = ref;
			url = result?.payment_url ?? result?.paymentUrl ?? null;
			break;
		}
		case "commet": {
			if (!customerId) {
				const existing = await call("/customers/" + ref, { missing: true });
				const customer =
					existing ??
					(await call("/customers", {
						key: "customer-" + ref,
						body: { id: ref, email },
					}));
				if (customer?.id !== ref && customer?.externalId !== ref)
					return unavailable();
				customerId = required(customer.id);
			}
			const result = await call("/subscriptions", {
				key,
				body: {
					customerId,
					planId: product,
					successUrl: returnUrl,
					skipTrial: true,
				},
			});
			subscriptionId = required(result?.id);
			url = result?.checkoutUrl ?? null;
			break;
		}
	}
	return {
		customerId,
		checkoutId,
		subscriptionId,
		url: url === null ? null : destination(config, url),
	};
}

export async function openPortal(
	config: ActiveIntegration,
	account: Customer,
	returnUrl: string,
) {
	const call = transport(config);
	const customer = required(account.customerId);
	let url: unknown;
	switch (config.provider) {
		case "stripe":
			url = (
				await call("/billing_portal/sessions", {
					body: { customer, return_url: returnUrl },
				})
			)?.url;
			break;
		case "polar":
			url = (
				await call("/customer-sessions/", {
					body: { customer_id: customer, return_url: returnUrl },
				})
			)?.customer_portal_url;
			break;
		case "creem":
			url = (
				await call("/customers/billing", { body: { customer_id: customer } })
			)?.customer_portal_link;
			break;
		case "autumn":
			url = (
				await call("/billing.open_customer_portal", {
					body: { customer_id: customer, return_url: returnUrl },
				})
			)?.url;
			break;
		case "commet":
			url = (
				await call("/portal/sessions", {
					body: { customerId: customer, returnUrl },
				})
			)?.portalUrl;
			break;
		case "chargebee":
			url = fields(
				(
					await call("/portal_sessions", {
						body: { "customer[id]": customer, redirect_url: returnUrl },
					})
				)?.portal_session,
			).access_url;
			break;
	}
	return destination(config, url);
}

export interface Snapshot {
	customerId: string | null;
	subscriptionId: string | null;
	product: string | null;
	status: string;
	periodEnd: Date | null;
	trialEnd?: Date | null;
	purchasedSeats?: number | null;
}
/** Resolve entitlement from current provider data. Event payloads and browser returns grant nothing. */
export async function reconcile(
	config: ActiveIntegration,
	account: Customer,
): Promise<Snapshot> {
	const call = transport(config);
	const ref = account.reference;
	let customerId = account.customerId;
	const catalog = new Set(config.settings.plans.map((item) => item.product));
	let subscriptions: Fields[] = [];
	switch (config.provider) {
		case "stripe": {
			const result = await call(
				`/subscriptions?customer=${required(customerId)}&status=all&limit=100`,
			);
			if (!Array.isArray(result?.data)) return unavailable();
			subscriptions = list(result.data).map((s) => {
				if (identifier(s.customer) !== customerId || s.livemode !== config.live)
					return unavailable();
				const items = list(fields(s.items).data);
				const item = items[0];
				const quantity = item?.quantity;
				const licensed =
					items.length === 1 &&
					fields(s.items).has_more !== true &&
					seatPrice(item?.price);
				const trialEnd =
					s.status === "trialing" &&
					typeof s.trial_end === "number" &&
					Number.isSafeInteger(s.trial_end) &&
					s.trial_end > 0 &&
					s.trial_end < 1e11
						? timestamp(s.trial_end)
						: null;
				return {
					id: s.id,
					status:
						s.status === "trialing" && !trialEnd
							? "unconfirmed_trial"
							: s.status,
					product: item?.price,
					item,
					single: items.length === 1 && fields(s.items).has_more === false,
					invoice: s.latest_invoice,
					pending: !!s.pending_update,
					end: item?.current_period_end ?? s.current_period_end,
					trialEnd,
					purchasedSeats:
						licensed &&
						typeof quantity === "number" &&
						Number.isSafeInteger(quantity) &&
						quantity >= 1 &&
						quantity <= 1_000_000
							? quantity
							: null,
				};
			});
			break;
		}
		case "chargebee": {
			const result = await call(
				`/subscriptions?customer_id[is]=${ref}&limit=100`,
				{ missing: true },
			);
			if (result && !Array.isArray(result.list)) return unavailable();
			subscriptions = list(result?.list).map((row) => {
				const s = fields(row.subscription);
				if (s.customer_id !== ref) return unavailable();
				return {
					id: s.id,
					status: s.status,
					product: list(s.subscription_items)[0]?.item_price_id,
					end: s.current_term_end,
				};
			});
			break;
		}
		case "polar": {
			const result = await call(`/customers/external/${ref}/state`, {
				missing: true,
			});
			if (result) {
				if (
					result.external_id !== ref ||
					!Array.isArray(result.active_subscriptions)
				)
					return unavailable();
				customerId = required(result.id);
				subscriptions = list(result.active_subscriptions).map((s) => ({
					id: s.id,
					status: s.status,
					product: s.product_id,
					end: s.current_period_end,
				}));
			}
			break;
		}
		case "creem": {
			let id = account.subscriptionId;
			if (!id) {
				const checkout = await call(
					`/checkouts?checkout_id=${required(account.checkoutId)}`,
				);
				if (
					checkout?.id !== account.checkoutId ||
					fields(checkout?.metadata).allauth_reference !== ref
				)
					return unavailable();
				if (checkout?.status !== "completed") break;
				customerId = required(checkout.customer);
				id = required(checkout.subscription);
			}
			const s = await call(`/subscriptions?subscription_id=${required(id)}`);
			if (s?.id !== id || identifier(s.customer) !== customerId)
				return unavailable();
			subscriptions = [
				{
					id,
					status: s.status,
					product: s.product,
					end: s.current_period_end_date,
				},
			];
			break;
		}
		case "commet": {
			const s = account.subscriptionId
				? await call("/subscriptions/" + required(account.subscriptionId))
				: await call(
						"/subscriptions/active?customerId=" + required(customerId),
					);
			if (s && Object.keys(s).length) {
				if (s.customerId !== customerId && s.customerId !== ref)
					return unavailable();
				subscriptions = [
					{
						id: s.id,
						status: s.status,
						product: s.plan,
						end: fields(s.currentPeriod).end,
					},
				];
			}
			break;
		}
		case "autumn": {
			const result = await call("/customers.get", {
				body: { customer_id: ref },
				missing: true,
			});
			if (result) {
				if (result.id !== ref || !Array.isArray(result.subscriptions))
					return unavailable();
				subscriptions = list(result.subscriptions).map((s) => ({
					id: s.id ?? s.plan_id ?? s.planId,
					status: s.past_due || s.pastDue ? "past_due" : s.status,
					product: s.plan_id ?? s.planId,
					end: s.current_period_end ?? s.currentPeriodEnd,
				}));
			}
			break;
		}
	}
	const active = (row: Fields) =>
		[
			"active",
			"trialing",
			"in_trial",
			"non_renewing",
			"scheduled_cancel",
		].includes(String(row.status));
	const recognized = subscriptions.filter((item) =>
		catalog.has(identifier(item.product) ?? ""),
	);
	const selected = recognized.find(active) ?? recognized[0] ?? subscriptions[0];
	if (!selected)
		return {
			customerId,
			subscriptionId: null,
			product: null,
			status: "none",
			periodEnd: null,
		};
	const product = required(selected.product);
	const plan = config.settings.plans.find((entry) => entry.product === product);
	if (plan && hasSeatTerms(plan))
		selected.purchasedSeats = active(selected)
			? await confirmedSeatQuantity(config, plan, selected, customerId)
			: null;
	const trialEnd = selected.trialEnd instanceof Date ? selected.trialEnd : null;
	const paidThrough = timestamp(selected.end);
	const periodEnd =
		trialEnd && (!paidThrough || trialEnd < paidThrough)
			? trialEnd
			: paidThrough;
	let status = required(selected.status);
	if (active(selected)) status = catalog.has(product) ? "active" : "unmapped";
	if (status === "cancelled") status = "canceled";
	if (periodEnd && periodEnd.valueOf() <= Date.now() && status === "active")
		status = trialEnd ? "trial_ended" : "expired";
	return {
		customerId,
		subscriptionId: required(selected.id),
		product,
		status,
		periodEnd,
		trialEnd,
		purchasedSeats:
			typeof selected.purchasedSeats === "number"
				? selected.purchasedSeats
				: null,
	};
}

/** Events come only from the authenticated application backend. */
export async function sendMeter(
	config: ActiveIntegration,
	account: Customer,
	meter: { feature: string; value: number; seats?: boolean },
	key: string,
) {
	const call = transport(config);
	const customer = required(account.customerId);
	if (!config.settings.features.includes(meter.feature))
		throw httpError("BAD_REQUEST");
	if (config.provider === "commet") {
		if (meter.seats)
			await call("/seats", {
				method: "PUT",
				key,
				body: {
					customerId: customer,
					featureCode: meter.feature,
					count: meter.value,
				},
			});
		else
			await call("/usage/events", {
				key,
				body: {
					customerId: customer,
					featureCode: meter.feature,
					value: meter.value,
					eventId: key,
				},
			});
	} else if (meter.seats) throw httpError("BAD_REQUEST");
	else if (config.provider === "polar")
		await call("/events/ingest", {
			body: {
				events: [
					{
						name: meter.feature,
						customer_id: customer,
						external_id: key,
						metadata: { value: meter.value },
					},
				],
			},
		});
	else if (config.provider === "autumn")
		await call("/balances.track", {
			key,
			body: {
				customer_id: customer,
				feature_id: meter.feature,
				value: meter.value,
				idempotency_key: key,
				async: false,
			},
		});
	else throw httpError("BAD_REQUEST");
}

export async function checkFeature(
	config: ActiveIntegration,
	account: Customer,
	feature: string,
) {
	if (!config.settings.features.includes(feature))
		throw httpError("BAD_REQUEST");
	const call = transport(config);
	const customer = required(account.customerId);
	if (config.provider === "autumn") {
		const response = await call("/balances.check", {
			body: { customer_id: customer, feature_id: feature },
		});
		return { allowed: response?.allowed === true };
	}
	if (config.provider === "commet") {
		const response = await call(
			`/feature-access/${encodeURIComponent(feature)}?customerId=${customer}`,
		);
		return {
			allowed: response?.allowed === true && response.enabled !== false,
		};
	}
	throw httpError("BAD_REQUEST");
}

/** The only Dub payload is a consenting, attributed sign-up and a project-bound opaque identifier. */
export async function trackLead(
	token: string,
	reference: string,
	eventName: string,
	clickId: string,
) {
	const response = await fetch("https://api.dub.co/track/lead", {
		method: "POST",
		redirect: "error",
		cache: "no-store",
		signal: AbortSignal.timeout(5000),
		headers: {
			"Content-Type": "application/json",
			authorization: "Bearer " + token,
			"Idempotency-Key": digest(reference),
		},
		body: JSON.stringify({ clickId, eventName, customerExternalId: reference }),
	}).catch(unavailable);
	if (!response.ok) return unavailable();
}
