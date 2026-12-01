import type { AuthEnvironment } from "../configuration";
import { ConsoleRequestError } from "../console/request-error";
import { httpError } from "../http-error";
import { withPlatformIssuerRuntime } from "../platform-issuer-runtime";
import type { ProjectBrokerFactor } from "./owned-project-broker-mfa";
import { projectBrokerTwoFactorBody } from "./owned-project-broker-mfa";
import type { Project } from "./registry";

export { projectBrokerTwoFactorBody } from "./owned-project-broker-mfa";

/** Invoked with the current registry row after verifiedProjectRequest has authenticated the signed transport. */
export async function projectBrokerTwoFactor(
	request: Request,
	project: Project,
	env: AuthEnvironment,
	parsedBody?: ProjectBrokerFactor,
): Promise<Response> {
	const origin = request.headers.get("allauth-proxy-origin");
	if (
		request.method !== "POST" ||
		!request.headers.get("allauth-proxy-signature") ||
		!origin ||
		!project.origins.includes(origin) ||
		request.headers.get("origin") !== origin
	)
		throw httpError("FORBIDDEN");
	const prefix = `allauth_project_${project.slug}.`;
	const cookies = (request.headers.get("cookie") || "")
		.split(";")
		.map((value) => value.trim());
	const read = (name: string) => {
		const found = cookies.filter(
			(pair) =>
				pair.split("=", 1)[0]?.replace(/^__Secure-/, "") === `${prefix}${name}`,
		);
		if (found.length !== 1)
			throw httpError("UNAUTHORIZED", {
				message: "This sign-in has expired. Start again.",
			});
		return found[0]!.slice(found[0]!.indexOf("=") + 1);
	};
	const body = projectBrokerTwoFactorBody.parse(
		parsedBody ?? (await request.json()),
	);
	const identity = {
		clientId: project.brokerClientId,
		slug: project.slug,
		origin,
	};
	const input = {
		...body,
		ticket: read("broker_mfa_ticket"),
		binding: read("broker_mfa_binding"),
	};
	const result = await withPlatformIssuerRuntime(env, async ({ candidate }) => {
		if (!candidate) throw httpError("SERVICE_UNAVAILABLE");
		try {
			return await candidate.brokerMfa.verify(identity, input, request.headers);
		} catch (error) {
			if (!(error instanceof ConsoleRequestError)) throw error;
			throw httpError(error.statusCode, { message: error.message });
		}
	});
	return Response.json(result, {
		headers: { "cache-control": "no-store", "referrer-policy": "no-referrer" },
	});
}
