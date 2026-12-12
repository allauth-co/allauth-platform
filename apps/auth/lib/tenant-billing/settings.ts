import * as z from "zod";

export const providers = [
	"stripe",
	"polar",
	"autumn",
	"creem",
	"commet",
	"chargebee",
] as const;
export type Provider = (typeof providers)[number];
export const providerLabels: Record<Provider, string> = {
	stripe: "Stripe",
	polar: "Polar",
	autumn: "Autumn",
	creem: "Creem",
	commet: "Commet",
	chargebee: "Chargebee",
};
export const meterProviders: readonly Provider[] = [
	"autumn",
	"commet",
	"polar",
];
export const code = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$/);
const product = z.strictObject({
	code,
	label: z.string().trim().min(1).max(90),
	product: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$/),
	entitlements: z
		.array(code)
		.max(32)
		.refine((items) => new Set(items).size === items.length)
		.optional(),
	trialDays: z.int().min(1).max(90).optional(),
	perSeat: z.literal(true).optional(),
});
export type SubscriptionPlan = z.infer<typeof product>;
export const tenantSettings = z
	.strictObject({
		provider: z.enum(providers).nullable(),
		enabled: z.boolean(),
		scope: z.enum(["user", "organization", "both"]),
		site: z.string().regex(/^(?:[a-z0-9][a-z0-9-]{0,61}[a-z0-9])?$/),
		plans: z.array(product).max(24),
		features: z.array(code).max(32),
		dub: z.strictObject({
			enabled: z.boolean(),
			event: z.string().trim().min(1).max(80),
		}),
	})
	.refine(
		(s) =>
			(!s.enabled || (!!s.provider && s.plans.length > 0)) &&
			(!s.enabled || s.provider !== "chargebee" || !!s.site) &&
			(s.provider === "chargebee" || !s.site) &&
			(!s.features.length ||
				(!!s.provider && meterProviders.includes(s.provider))) &&
			new Set(s.plans.map((item) => item.code)).size === s.plans.length &&
			new Set(s.plans.map((item) => item.product)).size === s.plans.length &&
			s.plans.every(
				(plan) =>
					(!plan.trialDays || s.provider === "stripe") &&
					(!plan.perSeat ||
						(s.provider === "stripe" && s.scope === "organization")) &&
					!plan.entitlements?.some((feature) => s.features.includes(feature)),
			) &&
			new Set(s.features).size === s.features.length,
	);
const secret = z
	.string()
	.trim()
	.min(8)
	.max(1024)
	.regex(/^[!-~]+$/);
export const secrets = z.strictObject({
	apiKey: secret.optional(),
	webhookSecret: secret.optional(),
	webhookUser: code.optional(),
	dubToken: secret.optional(),
});
export const settingsPatch = z.strictObject({
	revenueReporting: z.boolean().optional(),
	version: z.number().int().min(0).max(2147483646),
	settings: tenantSettings,
	secrets: secrets.default({}),
	usageKey: z.enum(["keep", "rotate", "revoke"]).default("keep"),
	confirmProduction: z.boolean().optional(),
});
export type Settings = z.infer<typeof tenantSettings>;
export type Secrets = z.infer<typeof secrets>;
export type Patch = z.infer<typeof settingsPatch>;
export const initialSettings: Settings = {
	provider: null,
	enabled: false,
	scope: "user",
	site: "",
	plans: [],
	features: [],
	dub: { enabled: false, event: "Sign up" },
};
export interface PublicSettings {
	revenueEnabledAt?: string | null;
	canManage: boolean;
	version: number;
	environment: "development" | "production";
	settings: Settings;
	configured: Record<keyof Secrets, boolean>;
	usageKeyConfigured: boolean;
	webhookUrl: string;
	usageUrl: string;
	pending: number;
	failed: number;
	lastReconciled: string | null;
}
