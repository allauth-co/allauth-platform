import { APIError } from "better-auth";
import type { AuthEnvironment } from "../configuration";
import type { AuthInstance } from "../legacy-auth-fixture";
import type { ProjectBrokerFactor } from "./owned-project-broker-mfa";
import { projectBrokerTwoFactorBody } from "./owned-project-broker-mfa";
import type { Project } from "./registry";

export { projectBrokerTwoFactorBody } from "./owned-project-broker-mfa";

/** Invoked with the current registry row after verifiedProjectRequest has authenticated the signed transport. */
export async function projectBrokerTwoFactor(
	request: Request,
	project: Project,
	platform: AuthInstance | undefined,
	platformOrigin: string,
	parsedBody?: ProjectBrokerFactor,
	dispatchFactor?: (request: Request) => Promise<Response>,
	env?: AuthEnvironment,
): Promise<Response> {
	const origin = request.headers.get("allauth-proxy-origin");
	if (
		request.method !== "POST" ||
		!request.headers.get("allauth-proxy-signature") ||
		!origin ||
		!project.origins.includes(origin) ||
		request.headers.get("origin") !== origin
	)
		throw new APIError("FORBIDDEN");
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
			throw new APIError("UNAUTHORIZED", {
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
	const legacy = async () => {
		const { runWithAdapter } = await import("@better-auth/core/context");
		const { verifyBrokerTwoFactor } = await import("../broker-two-factor");
		const verify = async (
			instance: AuthInstance,
			dispatch?: typeof dispatchFactor,
		) =>
			runWithAdapter((await instance.$context).adapter, () =>
				verifyBrokerTwoFactor(
					instance,
					platformOrigin,
					identity,
					input,
					request.headers,
					dispatch,
				),
			);
		if (platform) return verify(platform, dispatchFactor);
		const { withAuth, dispatchPlatformAuth } = await import(
			"../legacy-auth-fixture"
		);
		return withAuth((instance, environment) =>
			verify(instance, (bound) =>
				dispatchPlatformAuth(bound, instance, environment),
			),
		);
	};
	const result = await legacy();
	return Response.json(result, {
		headers: { "cache-control": "no-store", "referrer-policy": "no-referrer" },
	});
}
