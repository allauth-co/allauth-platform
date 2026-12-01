import { platformApiRoute } from "@/lib/api";
import { brokerLogin } from "@/lib/broker-login";
import { withPortalAuthDispatch } from "@/lib/domains/hosting";
import { projectRegistryPool } from "@/lib/projects/registry";
import { httpError } from "../../../lib/http-error";

/** The central broker chooses only a native provider from a verified authorization request. */
export const GET = (request: Request) =>
	platformApiRoute(request, () =>
		withPortalAuthDispatch(request, async (dispatch, env, bound, binding) => {
			if (binding)
				throw httpError("BAD_REQUEST", {
					message: "Use the platform identity connection for this request.",
				});
			return brokerLogin(
				bound,
				env,
				async (id) => {
					const result = await projectRegistryPool(env).query(
						'SELECT 1 FROM public."oauthClient" WHERE "clientId"=$1 AND disabled IS DISTINCT FROM true AND "clientDiscoveryId" IS NULL',
						[id],
					);
					return result.rowCount === 1;
				},
				dispatch,
			);
		}),
	);
