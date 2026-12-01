const authPaths = new Set([
	"/enterprise-sign-in",
	"/sign-in",
	"/sign-up",
	"/forgot-password",
	"/reset-password",
	"/reset-link-sent",
	"/verify-email",
	"/magic-link",
	"/magic-link-sent",
	"/email-otp",
	"/two-factor",
	"/sign-out",
	"/auth-callback",
	"/auth-error",
	"/auth-redirect",
]);

export function isAuthenticationPath(path: string) {
	return authPaths.has(path);
}
