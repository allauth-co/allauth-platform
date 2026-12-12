import * as z from "zod";
import { oauthPreset, twitchIssuer } from "./oauth-presets";

const presetDiscovery = z.object({
	token_endpoint: z.string(),
	code_challenge_methods_supported: z.array(z.string()),
	scopes_supported: z.array(z.string()),
	claims_supported: z.array(z.string()),
	claims_parameter_supported: z.boolean().optional(),
});

/** Check advertised capabilities at activation without changing stored custom-provider metadata. */
export function checkPresetDiscovery(issuer: string, value: unknown) {
	if (!oauthPreset(issuer)) return;
	const result = presetDiscovery.parse(value);
	const twitch = issuer === twitchIssuer;
	// Twitch publishes only openid in discovery. Its email API scope is required for both claims.
	const requiredScopes = twitch ? ["openid"] : ["openid", "profile", "email"];
	if (
		!result.code_challenge_methods_supported.includes("S256") ||
		!requiredScopes.every((scope) => result.scopes_supported.includes(scope)) ||
		!["email", "email_verified"].every((claim) =>
			result.claims_supported.includes(claim),
		) ||
		(twitch &&
			(!result.claims_parameter_supported ||
				result.token_endpoint !== twitchIssuer + "/token"))
	)
		throw new Error("Provider no longer advertises the required capabilities.");
}

/** @see https://dev.twitch.tv/docs/authentication/getting-tokens-oidc/ */
export function managedAuthorization(issuer: string) {
	if (issuer === twitchIssuer)
		return {
			scopes: ["openid", "user:read:email"],
			claims: JSON.stringify({
				id_token: { email: null, email_verified: null },
			}),
		};
	return { scopes: ["openid", "profile", "email"] };
}

const twitchScopes = z
	.array(z.string().regex(/^[A-Za-z0-9_:.-]{1,128}$/))
	.max(100);

/** Normalize Twitch's array of scopes for oauth4webapi only at its exact token endpoint. */
export async function managedTokenResponse(
	issuer: string | undefined,
	request: Request,
	response: Response,
) {
	if (
		issuer !== twitchIssuer ||
		request.method !== "POST" ||
		request.url !== twitchIssuer + "/token" ||
		response.status !== 200 ||
		!/^application\/json(?:\s*;|$)/i.test(
			response.headers.get("content-type") ?? "",
		)
	)
		return response;
	const payload: unknown = await response.clone().json();
	if (
		!payload ||
		typeof payload !== "object" ||
		!("scope" in payload) ||
		!Array.isArray(payload.scope)
	)
		return response;
	const scopes = twitchScopes.parse(payload.scope);
	return Response.json({ ...payload, scope: scopes.join(" ") });
}
