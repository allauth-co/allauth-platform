import { platformApiRoute } from "@/lib/api";
import { withPlatformIssuerRuntime } from "@/lib/platform-issuer-runtime";

export async function GET(request: Request) {
	const response = await platformApiRoute(request, (env) =>
		withPlatformIssuerRuntime(env, async ({ candidate }) => {
			if (candidate) return candidate.brokerMfa.complete(request);
			return new Response("The platform issuer requires a writer migration.", {
				status: 503,
				headers: { "cache-control": "no-store" },
			});
		}),
	);
	response.headers.set("Referrer-Policy", "no-referrer");
	return response;
}
