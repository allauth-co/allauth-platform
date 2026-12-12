import * as z from "zod";
import {
	fetchPublicProjectHttps,
	publicProjectHttpsURL,
} from "../projects/owned-project-https";
import type { Project } from "../projects/registry";
import { projectOrigin } from "../projects/validation";

const publicURL = z
	.string()
	.max(2048)
	.refine((value) => {
		try {
			const url = publicProjectHttpsURL(value);
			return (
				!url.port &&
				!value.includes("*") &&
				!value.includes("?") &&
				!url.hostname.endsWith(".")
			);
		} catch {
			return false;
		}
	});
export const issuerURL = publicURL.refine((value) => {
	const url = new URL(value);
	return value === url.origin || value === url.href;
});
export const documentURL = publicURL.refine((value) => {
	const url = new URL(value);
	return value === url.href && value.length <= 256 && url.pathname !== "/";
});
export const providerLabel = z
	.string()
	.trim()
	.min(1)
	.max(48)
	.regex(/^[\p{L}\p{N} ._&'()-]+$/u);
const scopes = ["openid", "profile", "email"];
const discovery = z.object({
	issuer: issuerURL,
	authorization_endpoint: publicURL,
	token_endpoint: publicURL,
	jwks_uri: publicURL,
	userinfo_endpoint: publicURL.optional(),
	id_token_signing_alg_values_supported: z.array(z.string()).min(1).max(32),
	code_challenge_methods_supported: z.array(z.string()).optional(),
	token_endpoint_auth_methods_supported: z.array(z.string()).optional(),
	response_types_supported: z.array(z.string()).optional(),
});
export type Discovery = z.infer<typeof discovery>;

/** Retain just the endpoints and methods supported by the native code flow. */
export function parseDiscovery(issuer: string, value: unknown) {
	const result = discovery.parse(value);
	const origin = new URL(issuer).origin;
	const endpoints = [
		result.authorization_endpoint,
		result.token_endpoint,
		result.jwks_uri,
		result.userinfo_endpoint,
	];
	const methods = result.token_endpoint_auth_methods_supported ?? [
		"client_secret_basic",
	];
	const algorithms = result.id_token_signing_alg_values_supported.filter(
		(item) => ["RS256", "ES256", "PS256"].includes(item),
	);
	if (
		result.issuer !== issuer ||
		!algorithms.length ||
		endpoints.some(
			(endpoint) => endpoint && new URL(endpoint).origin !== origin,
		) ||
		(result.code_challenge_methods_supported &&
			!result.code_challenge_methods_supported.includes("S256")) ||
		(result.response_types_supported &&
			!result.response_types_supported.includes("code")) ||
		!methods.some(
			(method) =>
				method === "client_secret_basic" || method === "client_secret_post",
		)
	)
		throw new Error("Incompatible OAuth discovery document.");
	return { ...result, id_token_signing_alg_values_supported: algorithms };
}

const client = z.object({
	client_id: documentURL,
	client_name: providerLabel,
	redirect_uris: z.array(publicURL).min(1).max(10),
	token_endpoint_auth_method: z.literal("none").default("none"),
	grant_types: z
		.tuple([z.literal("authorization_code")])
		.default(["authorization_code"]),
	response_types: z.tuple([z.literal("code")]).default(["code"]),
	scope: z.string().max(128).default("openid"),
	application_type: z.literal("web").default("web"),
	client_secret: z.never().optional(),
});
export type ClientDocument = z.infer<typeof client>;

/** This CIMD profile grants only same-site callbacks, PKCE, consent and basic identity scopes. */
export function parseClientDocument(
	source: string,
	value: unknown,
): ClientDocument {
	const result = client.parse(value);
	const origin = new URL(source).origin;
	const requested = result.scope.split(" ");
	if (
		result.client_id !== source ||
		!requested.includes("openid") ||
		requested.some((permission) => !scopes.includes(permission)) ||
		result.redirect_uris.some(
			(redirect) =>
				new URL(redirect).origin !== origin ||
				new URL(redirect).href !== redirect,
		)
	)
		throw new Error("Incompatible OAuth client document.");
	return result;
}

/** Read metadata exclusively through the bounded, DNS-pinned transport. */
export async function readOAuthDocument(source: string) {
	const response = await fetchPublicProjectHttps(
		new Request(publicURL.parse(source), {
			redirect: "error",
			headers: { accept: "application/json" },
		}),
		{ timeoutMs: 5000, maximumResponseBytes: 65536 },
	);
	if (
		response.status !== 200 ||
		!/^application\/json(?:\s*;|$)/i.test(
			response.headers.get("content-type") ?? "",
		)
	)
		throw new Error("OAuth metadata is unavailable.");
	return response.json() as Promise<unknown>;
}

/** Exclude the canonical origin, which always uses the normal registered callback. */
export function approvedPreviewOrigins(
	project: Pick<Project, "environment" | "primaryOrigin" | "origins"> | null,
) {
	return project?.environment === "development"
		? project.origins.filter(
				(origin) =>
					origin !== project.primaryOrigin &&
					projectOrigin.safeParse(origin).success,
			)
		: [];
}
