import type { AuthEnvironment } from "./configuration";
import { authOrigin } from "./configuration";
import { withPlatformIssuerRuntime } from "./platform-issuer-runtime";

export const disabledAuthPaths: readonly string[] = [
	"/token",
	"/two-factor/send-otp",
	"/two-factor/verify-otp",
];

/** Dispatch each platform request under its durable AllAuth writer lease. */
export function dispatchPlatformRequest(
	request: Request,
	env: AuthEnvironment,
): Promise<Response> {
	return withPlatformIssuerRuntime(env, async ({ candidate }) => {
		const incoming = new URL(request.url);
		const path = incoming.pathname.replace(/\/+$/, "");
		const endpoint = path.startsWith("/api/auth/")
			? path.slice("/api/auth".length)
			: path;
		if (disabledAuthPaths.includes(endpoint))
			return new Response("Not Found", { status: 404 });

		if (!candidate)
			return new Response("The platform issuer requires a writer migration.", {
				status: 503,
				headers: { "cache-control": "no-store" },
			});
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
		return new Response("Not Found", {
			status: 404,
			headers: { "cache-control": "no-store" },
		});
	});
}
