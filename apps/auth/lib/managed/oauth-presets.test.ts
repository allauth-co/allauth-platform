import { describe, expect, it } from "vitest";
import { resolveOAuthChange } from "./oauth-admin";
import { presetDocuments } from "./oauth-preset-fixtures";
import {
	managedAuthorization,
	managedTokenResponse,
} from "./oauth-preset-protocol";
import { oauthPreset, oauthPresets, twitchIssuer } from "./oauth-presets";

describe("managed provider presets", () => {
	it.each(
		presetDocuments,
	)("requires advertised PKCE, scopes and claims at $issuer", async (document) => {
		const preset = oauthPreset(document.issuer)!;
		expect(preset).toBeDefined();
		const mutation = {
			action: "settings" as const,
			settings: {
				enabled: true as const,
				issuer: preset.issuer,
				label: preset.label,
				clientId: "app",
				secret: "dev-secret",
				version: 0,
				popup: false,
				previews: [],
			},
		};
		const result = await resolveOAuthChange(mutation, async (url) => {
			expect(url).toBe(document.issuer + "/.well-known/openid-configuration");
			return document;
		});
		expect(result.metadata?.issuer).toBe(document.issuer);
		for (const incompatible of [
			{ code_challenge_methods_supported: undefined },
			{ scopes_supported: [] },
			{ claims_supported: ["email"] },
			{ token_endpoint: "https://other.example.com/token" },
			...(document.issuer === twitchIssuer
				? [
						{ claims_parameter_supported: false },
						{ token_endpoint: twitchIssuer + "/other" },
					]
				: []),
		])
			await expect(
				resolveOAuthChange(mutation, async () => ({
					...document,
					...incompatible,
				})),
			).rejects.toMatchObject({ statusCode: 400 });
	});
	it("never selects scopes based on a lookalike issuer", () => {
		expect(oauthPresets.map((item) => item.issuer)).toEqual(
			presetDocuments.map((item) => item.issuer),
		);
		for (const issuer of [
			twitchIssuer + "/",
			"https://id.twitch.tv.example.com/oauth2",
			"https://id.twitch.tv",
		]) {
			expect(oauthPreset(issuer)).toBeUndefined();
			expect(managedAuthorization(issuer)).toEqual({
				scopes: ["openid", "profile", "email"],
			});
		}
	});
	it("keeps non-token and error responses unchanged and rejects malformed Twitch scopes", async () => {
		const url = twitchIssuer + "/token";
		const token = new Request(url, { method: "POST" });
		const response = Response.json({ scope: ["openid", "user:read:email"] });
		const error = Response.json({ error: "denied" }, { status: 400 });
		expect(await managedTokenResponse(twitchIssuer, token, error)).toBe(error);
		expect(
			await managedTokenResponse(twitchIssuer, new Request(url), response),
		).toBe(response);
		expect(
			await managedTokenResponse("https://gitlab.com", token, response),
		).toBe(response);
		expect(
			await managedTokenResponse(
				twitchIssuer,
				new Request(url + "-other", { method: "POST" }),
				response,
			),
		).toBe(response);
		await expect(
			managedTokenResponse(
				twitchIssuer,
				token,
				Response.json({ scope: ["openid admin"] }),
			),
		).rejects.toThrow();
	});
});
