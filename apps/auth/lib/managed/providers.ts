import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";

type Transport = (url: string, init: RequestInit) => Promise<Response>;

function twilio(env: AuthEnvironment) {
	const account = setting(env, "ALLAUTH_TWILIO_ACCOUNT_SID").trim();
	const token = setting(env, "ALLAUTH_TWILIO_AUTH_TOKEN").trim();
	const service = setting(env, "ALLAUTH_TWILIO_VERIFY_SERVICE_SID").trim();
	if (
		!/^AC[a-f\d]{32}$/i.test(account) ||
		!/^VA[a-f\d]{32}$/i.test(service) ||
		!token
	)
		return null;
	return { service, authorization: "Basic " + btoa(account + ":" + token) };
}

/** Only expose site keys to challenge-capable clients. */
export function providerReadiness(env: AuthEnvironment) {
	const key = setting(env, "ALLAUTH_TURNSTILE_SITE_KEY").trim();
	const secret = setting(env, "ALLAUTH_TURNSTILE_SECRET_KEY").trim();
	return {
		sms: Boolean(twilio(env)),
		challenge: Boolean(key && secret),
		siteKey: key && secret ? key : null,
	};
}

async function verifyRequest(
	env: AuthEnvironment,
	path: string,
	body: URLSearchParams,
	transport: Transport,
) {
	const auth = twilio(env);
	if (!auth) throw new Error("SMS verification is unavailable.");
	const response = await transport(
		"https://verify.twilio.com/v2/Services/" + auth.service + "/" + path,
		{
			method: "POST",
			body,
			headers: { Authorization: auth.authorization },
			redirect: "error",
			signal: AbortSignal.timeout(8000),
			cache: "no-store",
		},
	);
	if (!response.ok) throw new Error("SMS verification failed.");
	return z
		.object({
			sid: z.string().regex(/^VE[a-f0-9]{32}$/i),
			service_sid: z.literal(auth.service),
			status: z.string(),
		})
		.parse(await response.json());
}

/** Request a code using the deployment's configured Verify service. */
export async function sendVerification(
	env: AuthEnvironment,
	phone: string,
	transport: Transport = fetch,
) {
	const result = await verifyRequest(
		env,
		"Verifications",
		new URLSearchParams({ To: phone, Channel: "sms" }),
		transport,
	);
	if (result.status !== "pending")
		throw new Error("SMS verification was not accepted.");
	return result.sid;
}

/** Check only the provider verification attached to this server-side challenge. */
export async function approveVerification(
	env: AuthEnvironment,
	sid: string,
	code: string,
	transport: Transport = fetch,
) {
	try {
		const result = await verifyRequest(
			env,
			"VerificationCheck",
			new URLSearchParams({ VerificationSid: sid, Code: code }),
			transport,
		);
		return result.sid === sid && result.status === "approved";
	} catch {
		return false;
	}
}

/** A successful provider response must match both the requesting site and operation. */
export async function verifyTurnstile(
	env: AuthEnvironment,
	response: string,
	hostname: string,
	action: string,
	transport: Transport = fetch,
) {
	const secret = setting(env, "ALLAUTH_TURNSTILE_SECRET_KEY").trim();
	if (!secret || !response || response.length > 2048 || !hostname) return false;
	try {
		const res = await transport(
			"https://challenges.cloudflare.com/turnstile/v0/siteverify",
			{
				method: "POST",
				body: new URLSearchParams({ secret, response }),
				redirect: "error",
				signal: AbortSignal.timeout(6000),
				cache: "no-store",
			},
		);
		return (
			res.ok &&
			z
				.object({
					success: z.literal(true),
					hostname: z.literal(hostname),
					action: z.literal(action),
				})
				.safeParse(await res.json()).success
		);
	} catch {
		return false;
	}
}
