/** Offline excerpts of provider discovery contracts for the managed sign-in tests.
 * @see https://gitlab.com/.well-known/openid-configuration
 * @see https://id.twitch.tv/oauth2/.well-known/openid-configuration
 */
export const presetDocuments = [
	{
		issuer: "https://gitlab.com",
		authorization_endpoint: "https://gitlab.com/oauth/authorize",
		token_endpoint: "https://gitlab.com/oauth/token",
		userinfo_endpoint: "https://gitlab.com/oauth/userinfo",
		jwks_uri: "https://gitlab.com/oauth/discovery/keys",
		scopes_supported: ["openid", "profile", "email"],
		response_types_supported: ["code"],
		token_endpoint_auth_methods_supported: [
			"client_secret_basic",
			"client_secret_post",
		],
		id_token_signing_alg_values_supported: ["RS256"],
		claims_supported: ["sub", "email", "email_verified"],
		code_challenge_methods_supported: ["plain", "S256"],
	},
	{
		issuer: "https://id.twitch.tv/oauth2",
		authorization_endpoint: "https://id.twitch.tv/oauth2/authorize",
		token_endpoint: "https://id.twitch.tv/oauth2/token",
		userinfo_endpoint: "https://id.twitch.tv/oauth2/userinfo",
		jwks_uri: "https://id.twitch.tv/oauth2/keys",
		scopes_supported: ["openid"],
		response_types_supported: ["code"],
		token_endpoint_auth_methods_supported: ["client_secret_post"],
		id_token_signing_alg_values_supported: ["RS256"],
		claims_supported: ["sub", "email", "email_verified"],
		claims_parameter_supported: true,
		code_challenge_methods_supported: ["S256"],
	},
];
