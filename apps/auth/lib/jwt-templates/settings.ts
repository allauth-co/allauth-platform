import * as z from "zod";
import { projectOrigin } from "../projects/validation";

export const templateClaimNames = [
	"email",
	"name",
	"username",
	"organization_id",
] as const;
const name = z.string().regex(/^[a-z][a-z0-9_-]{0,47}$/);
export const issueInput = z.strictObject({ template: name });
// Validate URL syntax before the project's origin checks construct a URL.
export const templateAudience = z
	.string()
	.startsWith("https://")
	.max(256)
	.refine((origin) => origin.trim() === origin)
	.pipe(z.url())
	.pipe(projectOrigin);
const alias = z
	.string()
	.regex(/^custom_[a-z][a-z0-9_]{0,39}$/)
	.optional();
const aliases = z.strictObject({
	email: alias,
	name: alias,
	username: alias,
	organization_id: alias,
});

export const jwtTemplate = z
	.strictObject({
		aliases: aliases.optional(),
		name,
		enabled: z.boolean().default(false),
		audience: templateAudience,
		ttlSeconds: z.int().min(30).max(300),
		claims: z
			.array(z.enum(templateClaimNames))
			.max(templateClaimNames.length)
			.refine((values) => new Set(values).size === values.length),
	})
	.refine(({ claims, aliases }) => {
		const keys = new Set<string>();
		for (const claim of templateClaimNames) {
			const key = aliases?.[claim];
			if (key === undefined) continue;
			if (!claims.includes(claim) || keys.has(key)) return false;
			keys.add(key);
		}
		return true;
	});
export const templateList = z
	.array(jwtTemplate)
	.max(8)
	.refine(
		(items) => new Set(items.map((item) => item.name)).size === items.length,
	);
export const templateChange = z.strictObject({
	version: z.int().nonnegative(),
	templates: templateList,
	rotate: z.boolean().default(false),
	confirmProduction: z.boolean().default(false),
});
export type JwtTemplate = z.infer<typeof jwtTemplate>;
export interface TemplateSettings {
	issuer: string;
	jwksUrl: string;
	audiences: string[];
	version: number;
	templates: JwtTemplate[];
	kid: string | null;
	canManage: boolean;
	environment: "development" | "production";
	previousUntil: string | null;
}

const field = z
	.string()
	.min(1)
	.max(320)
	.regex(/^[^\u0000-\u001f\u007f]+$/u);
export interface TemplateSubject {
	id: string;
	name: string;
	email: string;
	username: string | null;
	activeOrganizationId: string | null;
}

/** Build a fixed projection for both the synthetic preview and the verified server session. */
export function projectClaims(
	template: JwtTemplate,
	user: TemplateSubject,
	issuer: string,
	jti: string,
	iat: number,
	sessionEnd: number,
) {
	const exp = Math.min(iat + template.ttlSeconds, sessionEnd);
	if (!Number.isSafeInteger(exp) || exp <= iat) return null;
	const { claims } = template;
	if (
		!field.safeParse(user.id).success ||
		(claims.includes("name") && !field.safeParse(user.name).success) ||
		(claims.includes("email") && !field.safeParse(user.email).success) ||
		(claims.includes("username") &&
			user.username !== null &&
			!field.safeParse(user.username).success) ||
		(claims.includes("organization_id") &&
			!field.safeParse(user.activeOrganizationId).success)
	)
		return null;
	const payload = {
		iss: issuer,
		sub: user.id,
		aud: template.audience,
		template: template.name,
		jti,
		iat,
		exp,
		...(claims.includes("email") && {
			email: user.email,
			email_verified: true,
		}),
		...(claims.includes("name") && { name: user.name }),
		...(claims.includes("username") &&
			user.username && { username: user.username }),
		...(claims.includes("organization_id") && {
			organization_id: user.activeOrganizationId,
		}),
	};
	const mapped: Record<string, string> = {};
	for (const claim of templateClaimNames) {
		const key = template.aliases?.[claim];
		const value = payload[claim];
		if (key && typeof value === "string") {
			if (!alias.safeParse(key).success || Object.hasOwn(mapped, key))
				return null;
			mapped[key] = value;
		}
	}
	return { ...payload, ...mapped };
}

/** Preview a validated draft locally without session data, signing or network requests. */
export function previewClaims(
	template: JwtTemplate,
	settings: Pick<TemplateSettings, "issuer" | "audiences">,
) {
	const draft = jwtTemplate.safeParse(template);
	if (!draft.success || !settings.audiences.includes(draft.data.audience))
		return null;
	const now = Math.floor(Date.now() / 1000);
	return projectClaims(
		draft.data,
		{
			id: "example-user",
			email: "alex@example.invalid",
			name: "Alex Example",
			username: "alex",
			activeOrganizationId: "example-organization",
		},
		settings.issuer,
		"unsigned-preview",
		now,
		now + 300,
	);
}
