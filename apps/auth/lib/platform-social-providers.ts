import type { AuthEnvironment } from "./configuration";
import { setting } from "./configuration";

/** Read platform-owned provider credentials for browser authentication and account management. */
export function platformSocialProviders(env: AuthEnvironment, issuer: string) {
	function client(provider: "google" | "github" | "microsoft") {
		const prefix = provider.toUpperCase();
		const clientId = setting(env, prefix + "_CLIENT_ID");
		const clientSecret = setting(env, prefix + "_CLIENT_SECRET");
		return clientId && clientSecret
			? {
					clientId,
					clientSecret,
					redirectURI: issuer + "/api/auth/callback/" + provider,
				}
			: undefined;
	}
	const microsoft = client("microsoft");
	return {
		google: client("google"),
		github: client("github"),
		microsoft: microsoft && {
			...microsoft,
			tenantId: setting(env, "MICROSOFT_TENANT_ID") || "common",
		},
	};
}
