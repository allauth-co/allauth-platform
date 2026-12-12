import * as z from "zod";
import { canonicalIP } from "../control/security-policy";

// ISO 3166-1 alpha-2. Unknown and user-assigned codes cannot be denied reliably.
// cspell:disable-next-line
const countries = new Set(
	"AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split(
		" ",
	),
);
/** Accept only assigned country codes in both policy input and lookup results. */
export const registrationCountryCode = z
	.string()
	.trim()
	.toUpperCase()
	.refine((value) => countries.has(value));
const network = z
	.string()
	.trim()
	.toLowerCase()
	.max(48)
	.refine((value) => {
		const [address, bits, ...extra] = value.split("/");
		if (!address || !bits || extra.length || !/^(0|[1-9]\d{0,2})$/.test(bits))
			return false;
		const ip = canonicalIP(address);
		return (
			!!ip &&
			ip.includes(":") === address.includes(":") &&
			Number(bits) <= (ip.includes(":") ? 128 : 32)
		);
	});
const unique = (items: string[]) => new Set(items).size === items.length;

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
		blockedNetworks: z.array(network).max(50).refine(unique).optional(),
		blockedCountries: z
			.array(registrationCountryCode)
			.max(50)
			.refine(unique)
			.optional(),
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
