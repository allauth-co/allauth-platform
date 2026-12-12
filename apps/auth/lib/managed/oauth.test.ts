import { describe, expect, it } from "vitest";
import { storedSamlProviderId } from "../../scripts/project-engine-saml-approval.mjs";
import { ownedProjectOAuthStartInput } from "../projects/owned-project-oauth";
import { resolveOAuthChange } from "./oauth-admin";
import {
	approvedPreviewOrigins,
	parseClientDocument,
	parseDiscovery,
} from "./oauth-documents";

const issuer = "https://signin.example.com/org";
const metadata = {
	issuer,
	authorization_endpoint: issuer + "/auth",
	token_endpoint: issuer + "/token",
	jwks_uri: issuer + "/keys",
	id_token_signing_alg_values_supported: ["RS256"],
};
const url = "https://customer.example.com/client.json";
const client = {
	client_id: url,
	client_name: "Test application",
	redirect_uris: ["https://customer.example.com/return"],
	token_endpoint_auth_method: "none",
	scope: "openid profile email",
};
describe("managed OAuth documents", () => {
	it("reserves the managed provider name in native social and enterprise routes", () => {
		expect(
			ownedProjectOAuthStartInput.safeParse({ provider: "allauth_oidc" })
				.success,
		).toBe(true);
		expect(storedSamlProviderId.safeParse("allauth_oidc").success).toBe(false);
	});
	it("pins the issuer, code flow endpoints and asymmetric signatures", () => {
		expect(parseDiscovery(issuer, metadata)).toMatchObject(metadata);
		for (const patch of [
			{ issuer: "https://other.example.com" },
			{ token_endpoint: "https://other.example.com/token" },
			{ authorization_endpoint: "http://signin.example.com/auth" },
			{ jwks_uri: "https://127.0.0.1/jwks" },
			{ id_token_signing_alg_values_supported: ["none"] },
			{ code_challenge_methods_supported: ["plain"] },
		])
			expect(() => parseDiscovery(issuer, { ...metadata, ...patch })).toThrow();
	});
	it("requires exact pre-registered Development origins", () => {
		const project = {
			environment: "development" as const,
			primaryOrigin: "https://one.example.com",
			origins: ["https://two.example.com", "http://localhost:3000"],
		};
		expect(approvedPreviewOrigins(project)).toEqual(project.origins);
		expect(
			approvedPreviewOrigins({ ...project, environment: "production" }),
		).toEqual([]);
		expect(approvedPreviewOrigins(null)).toEqual([]);
	});
	it("requires a new approval after metadata changes", async () => {
		const { review } = await resolveOAuthChange(
			{ action: "inspect", url },
			async () => client,
		);
		const approval = {
			action: "approve" as const,
			url,
			version: 0,
			fingerprint: review!.fingerprint,
		};
		await expect(
			resolveOAuthChange(approval, async () => client),
		).resolves.toEqual({ review });
		await expect(
			resolveOAuthChange(approval, async () => ({
				...client,
				client_name: "Changed",
			})),
		).rejects.toMatchObject({ statusCode: 409 });
	});
	it("matches the document URL and limits imports to public web code clients", () => {
		expect(parseClientDocument(url, client)).toMatchObject(client);
		for (const patch of [
			{ client_id: url + "2" },
			{ redirect_uris: ["https://different.example.com/cb"] },
			{ redirect_uris: ["http://customer.example.com/cb"] },
			{ redirect_uris: ["https://customer.example.com/*"] },
			{ scope: "openid admin" },
			{ token_endpoint_auth_method: "client_secret_basic" },
			{ client_secret: "forbidden" },
			{ grant_types: ["implicit"] },
		])
			expect(() => parseClientDocument(url, { ...client, ...patch })).toThrow();
	});
});
