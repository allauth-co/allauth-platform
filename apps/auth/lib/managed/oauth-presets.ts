export const twitchIssuer = "https://id.twitch.tv/oauth2";

/** One managed provider per realm. These public presets supply no credentials. */
export const oauthPresets = [
	{
		label: "GitLab",
		issuer: "https://gitlab.com",
		docs: "https://docs.gitlab.com/integration/openid_connect_provider/",
		instructions:
			"Create a confidential GitLab.com application with openid, profile and email scopes. GitLab must share a verified public email for each user.",
	},
	{
		label: "Twitch",
		issuer: twitchIssuer,
		docs: "https://dev.twitch.tv/docs/authentication/getting-tokens-oidc/",
		instructions:
			"Register a confidential Twitch application. Sign-in requests openid and user:read:email for verified email.",
	},
] as const;

/** Match the full issuer including its path. A label never selects a protocol. */
export function oauthPreset(issuer?: string) {
	return oauthPresets.find((preset) => preset.issuer === issuer);
}
