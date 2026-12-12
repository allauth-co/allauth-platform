// cspell:words aamk aamt aaok
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import { httpError } from "../http-error";

const name = z
	.string()
	.trim()
	.min(1)
	.max(80)
	.regex(/^[^\p{Cc}]+$/u);
const id = z.uuid();
const organizationId = z
	.string()
	.min(1)
	.max(160)
	.regex(/^[^\p{Cc}]+$/u);
const scope = z
	.string()
	.max(80)
	.regex(/^[a-z][a-z0-9._-]*:[a-z][a-z0-9._-]*$/);
const unique = (items: string[]) => new Set(items).size === items.length;
const scopes = z.array(scope).min(1).max(16).refine(unique);
const expiresInDays = z.number().int().min(1).max(90).default(90);
const audience = id;

export const adminInput = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("enable") }),
	z.strictObject({
		action: z.literal("signingKey"),
		kid: id.nullable(),
		enabled: z.boolean(),
		confirm: z.literal(true),
	}),
	z.strictObject({ action: z.literal("disable"), confirm: z.literal(true) }),
	z.strictObject({
		action: z.literal("create"),
		name,
		expiresInDays,
		organizationScopes: z.array(scope).max(16).refine(unique).default([]),
	}),
	z.strictObject({
		action: z.literal("rotate"),
		id,
		version: z.number().int().positive(),
		expiresInDays,
	}),
	z.strictObject({ action: z.literal("revoke"), id }),
	z.strictObject({
		action: z.literal("grant"),
		machineId: id,
		audience,
		scopes,
	}),
	z.strictObject({ action: z.literal("withdraw"), machineId: id, audience }),
]);
export const machineInput = z.discriminatedUnion("action", [
	z.strictObject({
		action: z.literal("issueJwt"),
		audience,
		scopes,
		expiresInSeconds: z.number().int().min(1).max(60).default(60),
	}),
	z.strictObject({ action: z.literal("verifyJwt"), scopes }),
	z.strictObject({
		action: z.literal("issue"),
		audience,
		scopes,
		expiresInSeconds: z.number().int().min(1).max(3600).default(300),
	}),
	z.strictObject({ action: z.literal("revoke"), id }),
	z.strictObject({ action: z.literal("verify"), scopes }),
	z.strictObject({
		action: z.literal("verifyOrganizationKey"),
		organizationId,
		scopes,
	}),
]);
export const organizationInput = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("list"), organizationId }),
	z.strictObject({
		action: z.literal("create"),
		organizationId,
		name,
		audience,
		scopes,
		expiresInDays,
	}),
	z.strictObject({
		action: z.literal("rotate"),
		organizationId,
		id,
		expiresInDays,
	}),
	z.strictObject({ action: z.literal("revoke"), organizationId, id }),
]);

/** Operator-configurable safety bounds work without a billing account on either deployment type. */
export function machineLimits(env: AuthEnvironment) {
	function limit(name: string, fallback: number, maximum: number) {
		const value = setting(env, name);
		if (!value) return fallback;
		if (!/^\d+$/.test(value) || Number(value) > maximum)
			throw httpError("SERVICE_UNAVAILABLE");
		return Number(value);
	}
	return {
		perProject: limit("ALLAUTH_MACHINES_PER_PROJECT", 50, 200),
		perOrganization: limit("ALLAUTH_KEYS_PER_ORGANIZATION", 20, 200),
		tokensPerMachine: limit("ALLAUTH_TOKENS_PER_MACHINE", 1000, 10000),
	};
}

/** Server requests have exactly one machine credential and a bearer only for introspection. */
export function machineAuthorization(
	request: Request,
	input: z.infer<typeof machineInput>,
) {
	const headers = request.headers;
	if (
		request.method !== "POST" ||
		new URL(request.url).search ||
		[
			"origin",
			"cookie",
			"allauth-backend-key",
			"allauth-proxy-signature",
			"x-api-key",
			"sec-fetch-site",
		].some((name) => headers.has(name))
	)
		throw httpError("FORBIDDEN");
	const key = headers.get("allauth-machine-key") ?? "";
	const authorization = headers.get("authorization");
	if (!/^aamk_[A-Za-z0-9_-]{43}$/.test(key)) throw httpError("UNAUTHORIZED");
	if (
		input.action === "issue" ||
		input.action === "issueJwt" ||
		input.action === "revoke"
	) {
		if (authorization !== null) throw httpError("UNAUTHORIZED");
		return { key, bearer: "" };
	}
	const pattern =
		input.action === "verifyJwt"
			? /^Bearer ([A-Za-z0-9_-]{1,256}\.[A-Za-z0-9_-]{1,3200}\.[A-Za-z0-9_-]{86})$/
			: input.action === "verify"
				? /^Bearer (aamt_[A-Za-z0-9_-]{43})$/
				: /^Bearer (aaok_[A-Za-z0-9_-]{43})$/;
	const bearer = pattern.exec(authorization ?? "")?.[1];
	if (!bearer) throw httpError("UNAUTHORIZED");
	return { key, bearer };
}
