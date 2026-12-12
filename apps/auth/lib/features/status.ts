import type { AuthPolicy } from "../auth-policy/policy";
import type { AuthEnvironment } from "../configuration";
import { projectEmailEnvironment } from "../configuration";
import { emailConfigured } from "../email/send";
import { providerReadiness } from "../managed/providers";
import type { Provider } from "../tenant-billing/settings";
import { providerLabels, providers } from "../tenant-billing/settings";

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

export interface FeatureOptions {
	project: boolean;
	projectSlug?: string;
	environment?: "development" | "production";
	policy?: AuthPolicy;
	sms?: boolean;
	smsEnabled?: boolean;
	challenge?: boolean;
	challengeEnabled?: boolean;
	preview?: boolean;
	popup?: boolean;
	direct?: boolean;
	custom?: boolean;
	cimd?: boolean;
	device?: boolean;
	scim?: boolean;
	sso?: boolean;
	billing?: Provider | null;
	dub?: boolean;
}

/** Public capability summaries contain configuration booleans and never credential values. */
export function featureInventory(
	env: AuthEnvironment,
	options: FeatureOptions = {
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
	const ready = providerReadiness(env);
	const phone = options.project
		? options.policy?.phoneAuthentication
		: undefined;
	const smsMethod = phone?.smsSecondFactor
		? "Accounts with a verified phone and no authenticator must enter an SMS code after primary sign-in."
		: "Users can verify a phone number and sign in with a code.";
	const managed = (name: "sms" | "challenge"): FeatureStatus => {
		if (
			!ready[name] ||
			(name === "sms" &&
				options.smsEnabled &&
				options.challengeEnabled &&
				!ready.challenge)
		)
			return "provider-required";
		if (options[name]) return "enabled";
		return (name === "sms" ? options.smsEnabled : options.challengeEnabled)
			? "limited"
			: "optional";
	};
	const policy = options.policy;
	const google = configured("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET");
	const external =
		options.custom ||
		options.direct ||
		google ||
		(!options.project &&
			(configured("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET") ||
				configured("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET")));
	const scimSecret =
		typeof env.SCIM_CREDENTIAL_HASH_SECRET === "string" &&
		env.SCIM_CREDENTIAL_HASH_SECRET.length >= 32;
	const creation = policy?.organizationCreation;
	return [
		row(
			"admin",
			"User administration",
			"enabled",
			"Verified workspace owners and administrators manage their applications. Platform administration uses a separate role.",
		),
		row(
			"organization",
			"Organizations and teams",
			creation === "disabled" || creation === "admins-only"
				? "limited"
				: "enabled",
			creation === "disabled"
				? "New organization creation is off. Existing groups, roles and members remain available."
				: creation === "admins-only"
					? "Only administrators can create organizations."
					: "Verified users can create organizations and manage teams within their roles.",
		),
		row(
			"two-factor",
			"Two-factor authentication",
			"enabled",
			policy?.mfaMode === "required"
				? "MFA is required. Enrolled users can use TOTP or backup codes."
				: "Optional enrollment with TOTP and backup codes.",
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
			policy?.emailAndPasswordEnabled === false ? "optional" : "enabled",
			policy?.emailAndPasswordEnabled === false
				? "Username sign-in follows the disabled password policy."
				: "Username sign-in supplements email sign-in.",
		),
		row(
			"anonymous",
			"Guest accounts",
			options.project && policy?.signUpEnabled !== false
				? "enabled"
				: "optional",
			!options.project
				? "Only project environments support guest sign-in."
				: policy?.signUpEnabled === false
					? "Public sign-up is disabled, including guest sign-in."
					: "Guests remain unverified and cannot administer the service.",
			"AllAuth",
			options.project,
		),
		row(
			"one-tap",
			"Google One Tap",
			options.project ? "optional" : google ? "enabled" : "provider-required",
			options.project
				? "Google One Tap is available only on the platform."
				: "Requires the platform Google client and registered JavaScript origin. MFA still applies.",
			"AllAuth",
			!options.project,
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
			options.sso ? "enabled" : "provider-required",
			options.sso
				? "At least one organization has a verified domain and configured provider."
				: "Verify an organization domain and configure a SAML or OIDC provider.",
		),
		row(
			"scim",
			"Enterprise provisioning",
			scimSecret && options.sso && options.scim
				? "enabled"
				: "provider-required",
			!scimSecret
				? "The operator must configure the SCIM credential hash secret."
				: options.scim && options.sso
					? "An active directory connection has an unexpired credential."
					: "Verify an SSO provider and issue a credential for its directory connection.",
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
			options.device ? "enabled" : "limited",
			options.device
				? "Approved clients can request device authorization. Each approval requires a fresh verified login."
				: "Approve the device grant for a client before use. Management MCP uses a separate platform flow.",
		),
		row(
			"generic-oauth",
			"External OAuth providers",
			external || options.project ? "enabled" : "provider-required",
			options.custom
				? "An external OpenID Connect provider is enabled. Callback origins must match its registration."
				: external
					? "Built-in provider sign-in is configured. The additional OpenID Connect provider is off."
					: options.project
						? "The AllAuth broker is available. No direct or additional OpenID Connect provider is enabled."
						: "Configure a provider and register the exact callback URL.",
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
			managed("sms"),
			!ready.sms
				? "The operator must configure Twilio Verify."
				: !options.smsEnabled
					? "Enable SMS for this environment."
					: options.sms
						? smsMethod +
							(phone?.phoneSignUp && email
								? " New accounts can verify a phone first, then confirm their email."
								: "")
						: options.challengeEnabled && !options.challenge
							? "SMS requires the bot challenge. Check its configuration and monthly allowance."
							: "Monthly SMS allowance is unavailable.",
			"Twilio Verify",
		),
		row(
			"captcha",
			"Bot challenge",
			managed("challenge"),
			!ready.challenge
				? "The operator must configure Cloudflare Turnstile."
				: !options.challengeEnabled
					? "Enable registration and SMS challenges in this environment."
					: options.challenge
						? "Turnstile protects registration and SMS requests. The client must render the challenge."
						: "Challenges are required but the monthly allowance is unavailable.",
			"Turnstile",
		),
		row(
			"oauth-proxy",
			"OAuth preview proxy",
			options.preview ? "enabled" : "optional",
			options.environment === "development"
				? options.preview
					? "The custom OIDC provider accepts selected registered Development origins."
					: "Enable custom OIDC and select registered preview origins in Integrations."
				: "Preview callbacks are restricted to Development projects.",
			"AllAuth",
			options.environment === "development",
		),
		row(
			"oauth-popup",
			"OAuth popup",
			options.popup ? (external ? "enabled" : "provider-required") : "optional",
			!options.popup
				? "Popup sign-in is switched off."
				: external
					? "Popup-capable clients can open the sign-in window or continue in the current tab."
					: "Enable a supported external sign-in provider before using the popup.",
		),
		row(
			"cimd",
			"Client metadata discovery",
			options.cimd ? "enabled" : "optional",
			options.cimd
				? "At least one URL-identified client has an approved, enabled metadata document."
				: "Review a client metadata document before approving its public client. Automatic registration is disabled.",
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
			"Run the local Vitest fixtures documented in PLUGINS.md. There is no public test endpoint.",
			"Test utilities",
			false,
		),
		...([...providers, "dub"] as const).map((id) => {
			const conversion = id === "dub";
			const label = conversion ? "Dub" : providerLabels[id];
			const active =
				options.project && (conversion ? options.dub : options.billing === id);
			const other = !conversion && options.billing && options.billing !== id;
			return row(
				id,
				conversion ? "Dub conversion tracking" : label + " billing",
				active
					? "enabled"
					: !options.project || other
						? "optional"
						: "provider-required",
				!options.project
					? "Select an application environment to configure customer integrations. Workspace subscriptions are separate."
					: active
						? conversion
							? "Consenting, verified sign-ups can be attributed through the SDK."
							: "Checkout and the customer portal use this provider. Access follows the latest confirmed mapped subscription."
						: other
							? "Another billing provider is selected for this environment."
							: conversion
								? "Enable Dub, enter a token and call trackSignup after consent."
								: "Add provider credentials and subscription plans, then enable customer billing in Integrations.",
				label,
				options.project,
			);
		}),
	];
}
