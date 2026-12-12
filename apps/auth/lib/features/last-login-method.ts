const methodByPath = new Map([
	["/sign-in/email", "email"],
	["/sign-in/username", "username"],
	["/sign-in/phone-number", "phone-number"],
	["/phone-number/verify", "phone-number"],
	["/sign-in/email-otp", "email-otp"],
	["/email-otp/verify-email", "email-otp"],
	["/verify-email", "email"],
	["/magic-link/verify", "magic-link"],
	["/sign-in/passkey", "passkey"],
	["/passkey/verify-authentication", "passkey"],
	["/siwe/verify", "siwe"],
	["/two-factor/verify-totp", "two-factor"],
	["/two-factor/verify-backup-code", "two-factor"],
	["/sign-in/social", "social"],
	["/one-tap/callback", "google"],
]);

/** Append a display hint only when the caller has issued the final session. Never use this cookie for authorization. */
export function rememberLoginMethod(
	headers: Headers,
	prefix: string,
	path: string,
	secure: boolean,
) {
	const method =
		methodByPath.get(path) ??
		(path.startsWith("/sso/")
			? "sso"
			: /^\/(?:oauth2\/)?callback\/[^/]+$/.test(path)
				? "social"
				: undefined);
	if (!method) return;
	headers.append(
		"Set-Cookie",
		`${prefix}last_used_login_method=${method}; Path=/; SameSite=Lax; Max-Age=2592000${secure ? "; Secure" : ""}`,
	);
}
