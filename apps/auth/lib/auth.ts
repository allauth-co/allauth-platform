import type { AuthEngine } from "./auth-engine";
import { getAuthEnvironment } from "./auth-environment";
import type { AuthEnvironment } from "./configuration";
import { httpError } from "./http-error";
import { withPlatformIssuerRuntime } from "./platform-issuer-runtime";

export { getAuthEnvironment } from "./auth-environment";

/** Use the admitted AllAuth issuer for the entire server-side operation. */
export async function withAuthEngine<T>(
	callback: (engine: AuthEngine, env: AuthEnvironment) => Promise<T>,
): Promise<T> {
	const env = await getAuthEnvironment();
	return withPlatformIssuerRuntime(env, async ({ candidate }) => {
		if (!candidate)
			throw httpError("SERVICE_UNAVAILABLE", {
				message: "The platform issuer requires a writer migration.",
			});
		return callback(await candidate.authEngine(), env);
	});
}
