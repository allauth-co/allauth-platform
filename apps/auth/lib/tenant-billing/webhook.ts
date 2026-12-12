import { createHmac, timingSafeEqual } from "node:crypto";
import { apiResponse, json } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { httpError } from "../http-error";
import { getProject, projectRegistryPool } from "../projects/registry";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { ActiveIntegration, Binding } from "./configuration";
import { activate, digest, readIntegration } from "./configuration";
import { boundedPayload } from "./payload";
import { fields, identifier } from "./provider";
import { reconcileRevenue } from "./revenue";

const encoder = new TextEncoder();
const equal = (actual: string, expected: string) =>
	actual.length === expected.length &&
	/^[ -~]+$/.test(actual) &&
	timingSafeEqual(encoder.encode(actual), encoder.encode(expected));
function fresh(value: string) {
	return (
		/^\d{10}$/.test(value) && Math.abs(Date.now() / 1000 - Number(value)) <= 300
	);
}

/** Validate the exact signed bytes before decoding an event or scheduling a provider read. */
export function verifiedNotice(
	config: ActiveIntegration,
	headers: Headers,
	raw: string,
) {
	const secret = config.credentials.webhookSecret;
	if (!secret || config.provider === "autumn") throw httpError("NOT_FOUND");
	const signature = (value: string, format: "hex" | "base64" = "hex") =>
		createHmac("sha256", secret).update(value).digest(format);
	let valid = false;
	let eventId: string | null = null;
	switch (config.provider) {
		case "stripe": {
			const pieces = (headers.get("stripe-signature") ?? "").split(",");
			const time =
				pieces.find((piece) => piece.startsWith("t="))?.slice(2) ?? "";
			const expected = signature(time + "." + raw);
			valid =
				fresh(time) &&
				pieces.some(
					(piece) => piece.startsWith("v1=") && equal(piece.slice(3), expected),
				);
			break;
		}
		case "polar": {
			const time = headers.get("webhook-timestamp") ?? "";
			eventId = identifier(headers.get("webhook-id"));
			const expected =
				"v1," + signature(eventId + "." + time + "." + raw, "base64");
			valid =
				!!eventId &&
				fresh(time) &&
				(headers.get("webhook-signature") ?? "")
					.split(" ")
					.some((piece) => equal(piece, expected));
			break;
		}
		case "creem":
			valid = equal(headers.get("creem-signature") ?? "", signature(raw));
			break;
		case "commet":
			valid = equal(headers.get("x-commet-signature") ?? "", signature(raw));
			break;
		case "chargebee":
			valid =
				!!config.credentials.webhookUser &&
				equal(
					headers.get("authorization") ?? "",
					"Basic " + btoa(config.credentials.webhookUser + ":" + secret),
				);
			break;
	}
	if (!valid) throw httpError("FORBIDDEN");
	let body: ReturnType<typeof fields>;
	try {
		body = fields(JSON.parse(raw));
	} catch {
		throw httpError("BAD_REQUEST");
	}
	if (config.provider === "stripe" && body.livemode !== config.live)
		throw httpError("FORBIDDEN");
	const data =
		config.provider === "stripe"
			? fields(fields(body.data).object)
			: fields(
					config.provider === "creem"
						? body.object
						: config.provider === "chargebee"
							? body.content
							: body.data,
				);
	const reference = identifier(
		data.client_reference_id ??
			fields(data.metadata).allauth_reference ??
			fields(data.customer).external_id ??
			data.external_id,
	);
	const customer = identifier(
		data.customer ??
			data.customer_id ??
			data.customerId ??
			fields(data.subscription).customer_id,
	);
	const checkout = identifier(data.id);
	eventId ??= identifier(body.id ?? body.eventId) ?? digest(raw);
	return { reference, customer, checkout, id: "hook:" + digest(eventId) };
}

/** A webhook can only advance the next reconciliation for a known account. */
export async function receiveNotice(
	request: Request,
	db: WorkspaceDatabase,
	project: Binding,
	config: ActiveIntegration,
) {
	const raw = await boundedPayload(request, 1024 * 1024);
	const notice = verifiedNotice(config, request.headers, raw);
	await db.query(
		`WITH recorded AS (
		INSERT INTO public."allauthTenantEvent" ("projectId",provider,id,kind,reference,"completedAt")
		SELECT c."projectId",c.provider,$3,'webhook',c.reference,now() FROM public."allauthTenantCustomer" c
		JOIN public."allauthTenantIntegration" i USING ("projectId")
		WHERE c."projectId"=$1 AND c.provider=$2 AND i.version=$7
		AND (c.reference=$4 OR c."customerId"=$5 OR c."checkoutId"=$6)
		ORDER BY (c."customerId" IS NOT DISTINCT FROM $5) DESC LIMIT 1 ON CONFLICT DO NOTHING RETURNING reference)
		UPDATE public."allauthTenantCustomer" SET "reconcileAt"=now()
		WHERE "projectId"=$1 AND provider=$2 AND reference IN (SELECT reference FROM recorded)`,
		[
			project.id,
			config.provider,
			notice.id,
			notice.reference,
			notice.customer,
			notice.checkout,
			config.version,
		],
	);
	await reconcileRevenue(db, project, config, raw);
	return json({ received: true });
}

export function tenantWebhook(request: Request, slug: string) {
	return apiResponse(async () => {
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		const db = projectRegistryPool(env);
		return receiveNotice(
			request,
			db,
			project,
			activate(await readIntegration(db, env, project), project),
		);
	});
}
