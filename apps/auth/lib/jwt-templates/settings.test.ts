import { describe, expect, it } from "vitest";
import { createTemplateKey, publicJwk, templateSigner } from "./keys";
import type { JwtTemplate } from "./settings";
import {
	issueInput,
	jwtTemplate,
	previewClaims,
	projectClaims,
	templateChange,
	templateList,
} from "./settings";

const template: JwtTemplate = {
	name: "read_reports",
	audience: "https://reports.fixture.example",
	claims: [],
	ttlSeconds: 60,
	enabled: false,
};
const issuer =
	"https://auth.fixture.example/api/projects/app/jwt-templates/project";
const user = {
	id: "verified",
	email: "fixture@example.invalid",
	name: "Fixture",
	username: null,
	activeOrganizationId: null,
	role: "admin",
	secret: "unrelated",
};

describe("project JWT templates", () => {
	it("maps only selected claims into unique application fields in both preview and issuance", () => {
		const draft = {
			...template,
			claims: ["email", "username", "name"],
			aliases: { email: "custom_verified_address", username: "custom_handle" },
		};
		const valid = jwtTemplate.parse(draft);
		expect(
			previewClaims(valid, { issuer, audiences: [draft.audience] }),
		).toMatchObject({
			custom_verified_address: "alex@example.invalid",
			custom_handle: "alex",
		});
		const issued = projectClaims(valid, user, issuer, "id", 10, 70);
		expect(issued).toMatchObject({
			custom_verified_address: user.email,
			email: user.email,
			email_verified: true,
		});
		expect(issued).not.toHaveProperty("custom_handle");
		for (const invalid of [
			{ email: "sub" },
			{ email: "__proto__" },
			{ email: "constructor" },
			{ email: "custom_{{user.secret}}" },
			{ email: "custom_id", name: "custom_id" },
			{ role: "custom_role" },
			{ organization_id: "custom_tenant" },
		]) {
			expect(
				jwtTemplate.safeParse({ ...draft, aliases: invalid }).success,
			).toBe(false);
		}
	});

	it("keeps defaults off and excludes arbitrary payloads and duplicate names", () => {
		expect(jwtTemplate.parse({ ...template, enabled: undefined }).enabled).toBe(
			false,
		);
		for (const claims of [
			["sub"],
			["email_verified"],
			["aud"],
			["email", "email"],
			["metadata"],
			["roles"],
			["scope"],
			["iat"],
			["__proto__"],
		]) {
			expect(jwtTemplate.safeParse({ ...template, claims }).success).toBe(
				false,
			);
		}
		for (const ttlSeconds of [29, 301, 30.5, "60"])
			expect(jwtTemplate.safeParse({ ...template, ttlSeconds }).success).toBe(
				false,
			);
		for (const audience of [
			"not-an-origin",
			"https://",
			"https://reports.fixture.example ",
			"http://localhost",
			"https://reports.fixture.example/",
			"https://reports.fixture.example?",
			"https://*.example",
			"https://a:b@reports.fixture.example",
		])
			expect(jwtTemplate.safeParse({ ...template, audience }).success).toBe(
				false,
			);
		expect(templateList.safeParse([template, template]).success).toBe(false);
		expect(
			templateList.safeParse(
				Array.from({ length: 9 }, (_, index) => ({
					...template,
					name: "t" + index,
				})),
			).success,
		).toBe(false);
		expect(
			templateChange.safeParse({
				version: 1,
				templates: [template],
				key: "override",
			}).success,
		).toBe(false);
		for (const field of [
			"sub",
			"claims",
			"aud",
			"alg",
			"issuer",
			"exp",
			"kid",
			"jwt",
			"templateName",
			"ttlSeconds",
		]) {
			expect(
				issueInput.safeParse({ template: "reports", [field]: "override" })
					.success,
			).toBe(false);
		}
		for (const name of ["bad name", "Upper", "a".repeat(49), "..", "0name"])
			expect(issueInput.safeParse({ template: name }).success).toBe(false);
	});
	it("projects only explicitly selected claims and caps expiry at session end", () => {
		const project = (input: JwtTemplate, end: number) =>
			projectClaims(input, user, issuer, "jti", 1500, end);
		expect(project(template, 1520)).toEqual({
			iss: issuer,
			sub: user.id,
			template: template.name,
			aud: template.audience,
			jti: "jti",
			iat: 1500,
			exp: 1520,
		});
		expect(project(template, 1500)).toBeNull();
		expect(
			project({ ...template, claims: ["username", "email"] }, 1800),
		).toEqual({
			...project(template, 1800),
			email: user.email,
			email_verified: true,
		});
		expect(
			project({ ...template, claims: ["organization_id"] }, 1800),
		).toBeNull();
		expect(
			projectClaims(
				{ ...template, claims: ["name"] },
				{ ...user, name: "a".repeat(321) },
				issuer,
				"jti",
				1500,
				1800,
			),
		).toBeNull();
	});
	it("keeps the unsaved draft preview synthetic and hides it for invalid or removed audiences", () => {
		const settings = { issuer, audiences: [template.audience] };
		const draft: JwtTemplate = {
			...template,
			claims: ["name", "email", "username", "organization_id"],
		};
		expect(previewClaims(draft, settings)).toMatchObject({
			sub: "example-user",
			email: "alex@example.invalid",
			organization_id: "example-organization",
			jti: "unsigned-preview",
		});
		expect(previewClaims(draft, { issuer, audiences: [] })).toBeNull();
		expect(previewClaims({ ...draft, name: "Bad name" }, settings)).toBeNull();
	});
	it("seals private keys to the immutable project and key ID and strips non-public parameters", async () => {
		const env = {
			ALLAUTH_AUTH_SECRET:
				"only-a-synthetic-fixture-secret-of-over-32-characters",
		};
		const { publicKey, privateKey } = await createTemplateKey(env, "first");
		expect(privateKey).toMatch(/^[a-f0-9]+$/);
		expect(
			publicJwk.parse({
				...publicKey,
				d: "private",
				jku: "https://other.example",
			}),
		).toEqual(publicKey);
		expect(
			(await templateSigner(env, "first", publicKey, privateKey)).kid,
		).toBe(publicKey.kid);
		await expect(
			templateSigner(env, "second", publicKey, privateKey),
		).rejects.toThrow();
		await expect(
			templateSigner(
				env,
				"first",
				{ ...publicKey, kid: crypto.randomUUID() },
				privateKey,
			),
		).rejects.toThrow();
		await expect(
			templateSigner(env, "first", publicKey, privateKey.slice(2)),
		).rejects.toThrow();
	});
});
