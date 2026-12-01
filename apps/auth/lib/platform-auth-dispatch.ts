import type { AuthEnvironment } from "./configuration";
import { authOrigin } from "./configuration";
import { withPlatformIssuerRuntime } from "./platform-issuer-runtime";
import type { PlatformIssuerWriterState } from "./platform-issuer-writer-lease";

export const disabledAuthPaths: readonly string[] = [
	"/token",
	"/two-factor/send-otp",
	"/two-factor/verify-otp",
];

type LegacyDispatch = (
	request: Request,
	env: AuthEnvironment,
	state: PlatformIssuerWriterState,
) => Promise<Response>;

/** Dispatch under the admitted writer, loading the compatibility handler only for unhandled routes. */
export function dispatchPlatformRequest(
	request: Request,
	env: AuthEnvironment,
	legacy?: LegacyDispatch,
): Promise<Response> {
	return withPlatformIssuerRuntime(env, async ({ state, candidate }) => {
		const incoming = new URL(request.url);
		const path = incoming.pathname.replace(/\/+$/, "");
		const endpoint = path.startsWith("/api/auth/")
			? path.slice("/api/auth".length)
			: path;
		if (disabledAuthPaths.includes(endpoint))
			return new Response("Not Found", { status: 404 });

		if (candidate) {
			const canonical = authOrigin(env);
			const bound =
				incoming.origin === canonical
					? request
					: new Request(
							`${canonical}${incoming.pathname}${incoming.search}`,
							request,
						);
			const device = await candidate.dispatchDevice(bound);
			if (device?.kind === "response") return device.response;
			const response = await candidate.dispatch(bound);
			if (response) return response;
		}

		const fallback =
			legacy ?? (await import("./auth")).dispatchLegacyPlatformAuth;
		return fallback(request, env, state);
	});
}
