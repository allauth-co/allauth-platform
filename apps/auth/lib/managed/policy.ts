import * as z from "zod";

const ceiling = z.number().int().min(0).max(1_000_000_000);
const limits = z
	.object({ free: ceiling, pro: ceiling, total: ceiling })
	.strict()
	.refine(
		(value) => value.pro >= value.free,
		"The Pro allowance must cover the Free allowance.",
	);
export const budgetInput = z
	.object({ sms: limits, challenge: limits })
	.strict();
export const serviceInput = z
	.object({ sms: z.boolean(), challenge: z.boolean(), travel: z.boolean() })
	.strict();
export type Service = keyof z.infer<typeof budgetInput>;
export type Budget = z.infer<typeof budgetInput>;
export type ServicePolicy = z.infer<typeof serviceInput>;
export const defaultBudget: Budget = {
	sms: { free: 0, pro: 0, total: 0 },
	challenge: { free: 0, pro: 0, total: 0 },
};
export const defaultPolicy: ServicePolicy = {
	sms: false,
	challenge: false,
	travel: false,
};

/** Hosted operations consume both the deployment budget and one workspace allowance. */
export function limitsFor(
	budget: Budget,
	plan: "free" | "pro" | "internal" | "self-hosted",
	service: Service,
) {
	if (plan === "self-hosted") return null;
	const caps = budget[service];
	return [caps.total, plan === "internal" ? caps.total : caps[plan]] as const;
}
