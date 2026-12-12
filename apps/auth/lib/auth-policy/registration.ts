import * as z from "zod";

const domain = z
	.string()
	.max(253)
	.regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/);
export const registrationEmail = z
	.string()
	.trim()
	.toLowerCase()
	.pipe(z.email().max(320));
const rule = z
	.string()
	.trim()
	.toLowerCase()
	.pipe(z.union([domain, z.email().max(320)]));
const rules = z
	.array(rule)
	.max(50)
	.refine((items) => new Set(items).size === items.length);
const terms = z.strictObject({
	version: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/),
	url: z
		.url()
		.max(512)
		.refine((value) => {
			try {
				const url = new URL(value);
				return (
					url.protocol === "https:" &&
					!url.username &&
					!url.password &&
					!url.search &&
					!url.hash &&
					url.href === value
				);
			} catch {
				return false;
			}
		}),
});

/** Optional restrictions on creation of new project accounts. */
export const registrationPolicySchema = z
	.strictObject({
		mode: z.enum(["open", "invite-only", "waitlist"]),
		allow: rules,
		deny: rules,
		blockDisposable: z.boolean(),
		blockAliases: z.boolean(),
		terms: terms.optional(),
	})
	.refine((value) => JSON.stringify(value).length <= 2600);
export type RegistrationPolicy = z.infer<typeof registrationPolicySchema>;

/** The only registration settings shared with the unauthenticated browser. */
export const publicRegistrationSchema = z.strictObject({
	mode: registrationPolicySchema.shape.mode,
	terms: terms.optional(),
});
export type PublicRegistration = z.infer<typeof publicRegistrationSchema>;

// Small explicit list, supplemented by each application's deny rules.
// cspell:words getnada yopmail
const disposableDomains = new Set([
	"10minutemail.com",
	"10minutemail.net",
	"dispostable.com",
	"getnada.com",
	"guerrillamail.com",
	"guerrillamail.net",
	"guerrillamail.org",
	"maildrop.cc",
	"mailinator.com",
	"sharklasers.com",
	"tempmail.com",
	"temp-mail.org",
	"throwawaymail.com",
	"trashmail.com",
	"yopmail.com",
]);

/** Exact allow entries never widen to subdomains. Denials include subdomains. */
export function registrationAddressAllowed(
	policy: RegistrationPolicy,
	input: string,
) {
	const result = registrationEmail.safeParse(input);
	if (!result.success) return false;
	const email = result.data;
	const [local, host] = email.split("@");
	if (!local || !host || host.endsWith(".invalid")) return false;
	if (
		policy.blockAliases &&
		(local.includes("+") ||
			host === "googlemail.com" ||
			(host === "gmail.com" && local.includes(".")))
	)
		return false;
	if (policy.deny.includes(email)) return false;
	const labels = host.split(".");
	for (let i = 0; i < labels.length - 1; i++) {
		const suffix = labels.slice(i).join(".");
		if (
			policy.deny.includes(suffix) ||
			(policy.blockDisposable && disposableDomains.has(suffix))
		)
			return false;
	}
	return (
		!policy.allow.length ||
		policy.allow.includes(email) ||
		policy.allow.includes(host)
	);
}
