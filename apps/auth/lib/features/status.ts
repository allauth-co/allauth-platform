import type { AuthEnvironment } from "../configuration";
import { projectEmailEnvironment } from "../configuration";
import { emailConfigured } from "../email/send";

export type FeatureStatus =
	| "enabled"
	| "limited"
	| "provider-required"
	| "optional"
	| "incompatible"
	| "development-only";
export interface FeatureAvailability {
	id: string;
	name: string;
	package: string;
	installed: boolean;
	status: FeatureStatus;
	detail: string;
	documentation: string;
}
export const featureStatusLabels: Record<FeatureStatus, string> = {
	enabled: "Enabled",
	limited: "Enabled with limits",
	"provider-required": "Needs provider setup",
	optional: "Optional · inactive",
	incompatible: "Inactive · incompatible",
	"development-only": "Development only",
};

/** Public capability summaries contain configuration booleans and never credential values. */
export function featureInventory(
	env: AuthEnvironment,
	options: { project: boolean; projectSlug?: string } = {
		project: false,
	},
): FeatureAvailability[] {
	const configured = (...keys: string[]) =>
		keys.every(
			(key) =>
				typeof env[key] === "string" && Boolean((env[key] as string).trim()),
		);
	const row = (
		id: string,
		name: string,
		status: FeatureStatus,
		detail: string,
		packageName = "AllAuth",
		installed = true,
	): FeatureAvailability => ({
		id,
		name,
		status,
		detail,
		package: packageName,
		installed,
		documentation:
			"https://github.com/allauth-co/allauth-platform/blob/main/apps/auth/PLUGINS.md",
	});
	const email = emailConfigured(
		projectEmailEnvironment(
			env,
			options.project ? options.projectSlug : undefined,
		),
	);
	return [
		row(
			"admin",
			"User administration",
			"enabled",
			"Verified workspace owners and administrators manage their applications; platform administration remains separate.",
		),
		row(
			"organization",
			"Organizations and teams",
			"enabled",
			"Project users, organizations, teams and roles stay isolated.",
		),
		row(
			"two-factor",
			"Two-factor authentication",
			"enabled",
			"TOTP and backup codes protect all new native sessions.",
		),
		row(
			"passkey",
			"Passkeys",
			"enabled",
			"Requires a supported browser and the configured app origin.",
		),
		row(
			"magic-link",
			"Magic links",
			email ? "enabled" : "provider-required",
			"Requires configured transactional email delivery.",
		),
		row(
			"email-otp",
			"Email codes",
			email ? "enabled" : "provider-required",
			"Requires configured transactional email delivery.",
		),
		row(
			"username",
			"Usernames",
			"enabled",
			"Username sign-in supplements email sign-in.",
		),
		row(
			"anonymous",
			"Guest accounts",
			options.project ? "enabled" : "optional",
			"Project-only guest accounts remain unverified and cannot administer the service.",
		),
		row(
			"one-tap",
			"Google One Tap",
			!options.project && configured("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
				? "enabled"
				: "provider-required",
			options.project
				? "Projects use the configured AllAuth broker; One Tap is limited to the platform."
				: "Requires the platform Google client and registered JavaScript origin; MFA still applies.",
		),
		row(
			"siwe",
			"Ethereum wallet sign-in",
			"limited",
			"Locally verifies EOA signatures and signed app origin. No RPC, ENS or smart-contract wallet validation.",
		),
		row(
			"multi-session",
			"Multiple accounts",
			"enabled",
			"Cookie sessions remain isolated by project.",
		),
		row(
			"last-login-method",
			"Last sign-in method",
			"enabled",
			"Remembers the last native sign-in method.",
		),
		row(
			"sso",
			"Enterprise sign-in",
			"provider-required",
			"Installed; requires each organization's verified domain and identity provider settings.",
		),
		row(
			"scim",
			"Enterprise provisioning",
			configured("SCIM_CREDENTIAL_HASH_SECRET")
				? "enabled"
				: "provider-required",
			"Connection management is installed; actual provisioning requires a verified enterprise SSO connection and external provider setup.",
		),
		row(
			"api-key",
			"API keys",
			"enabled",
			"Scoped API credentials do not create browser or administrator sessions.",
		),
		row(
			"jwt",
			"JWT signing",
			"enabled",
			"OAuth-issued tokens use the configured issuer and approved resources.",
		),
		row(
			"bearer",
			"Server session tokens",
			"limited",
			"Signed tokens only. Browser, administration, audit, device-consent and agent routes cannot use this mechanism.",
		),
		row(
			"one-time-token",
			"One-time session tokens",
			"limited",
			"Server-generated hashed tokens expire after one minute; no browser generation, headers or session cookies.",
		),
		row(
			"oauth-provider",
			"OAuth and OpenID Connect",
			"enabled",
			"Managed application registration, exact redirects, PKCE and approved resources.",
		),
		row(
			"device-authorization",
			"Device sign-in",
			"limited",
			"Native OAuth device support and explicit approval. Requires an individually approved client device grant; approval needs a fresh verified login.",
		),
		row(
			"generic-oauth",
			"External OAuth providers",
			options.project ? "enabled" : "provider-required",
			options.project
				? "The project's configured AllAuth broker is active."
				: "Installed with no extra external providers; credentials and exact callbacks are required.",
		),
		row(
			"agent-auth",
			"Agent authentication",
			"limited",
			"Delegated registration, inline public keys, no dynamic hosts and no configured actions. Signed credentials use realm-scoped replay protection.",
		),
		row(
			"have-i-been-pwned",
			"Compromised password check",
			"enabled",
			"Free password-range lookup sends only a hash prefix. Password changes fail closed if the service is unavailable.",
		),
		row(
			"i18n",
			"Localized errors",
			"enabled",
			"AllAuth selects available translations from the Accept-Language header.",
		),
		row(
			"open-api",
			"API schema",
			"limited",
			"Verified administrators can read JSON; public interactive documentation is disabled.",
		),
		row(
			"phone-number",
			"SMS sign-in",
			"provider-required",
			"SMS sign-in requires a sender and a phone verification flow.",
			"SMS",
			false,
		),
		row(
			"captcha",
			"Bot challenge",
			"provider-required",
			"Requires a challenge provider, credentials and client integration.",
			"Bot challenge",
			false,
		),
		row(
			"oauth-proxy",
			"OAuth preview proxy",
			"optional",
			"Preview proxy integration is inactive.",
			"OAuth preview proxy",
			false,
		),
		row(
			"oauth-popup",
			"OAuth popup",
			"incompatible",
			"Browser sign-in uses the signed application proxy and cookie session.",
			"OAuth popup",
			false,
		),
		row(
			"cimd",
			"Client metadata discovery",
			"incompatible",
			"Client registration is managed by the application administrator.",
			"Client metadata discovery",
			false,
		),
		row(
			"mcp",
			"Management MCP authentication",
			"enabled",
			"Connect the management MCP with a verified platform account using device authorization. Workspace membership controls access to applications.",
		),
		row(
			"test-utils",
			"Testing utilities",
			"development-only",
			"Compatibility fixtures run during development and CI.",
			"Test utilities",
			false,
		),
		...[
			["stripe", "Stripe billing", "Stripe"],
			["polar", "Polar billing", "Polar"],
			["autumn", "Autumn billing", "Autumn"],
			["creem", "Creem billing", "Creem"],
			["commet", "Commet billing", "Commet"],
			["chargebee", "Chargebee billing", "Chargebee"],
			["dub", "Dub conversion tracking", "Dub"],
		].map(([id, name, packageName]) =>
			row(
				id!,
				name!,
				"provider-required",
				"Optional integration requiring a separate installation, provider account and application configuration.",
				packageName!,
				false,
			),
		),
	];
}
