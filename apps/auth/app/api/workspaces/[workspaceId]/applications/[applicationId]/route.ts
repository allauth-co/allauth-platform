import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { consoleBody } from "@/lib/console/database";
import { httpError } from "@/lib/http-error";
import {
	previewApplicationRemoval,
	removeUnusedApplication,
} from "@/lib/workspaces/application-removal";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";

type Context = {
	params: Promise<{ workspaceId: string; applicationId: string }>;
};

/** Preview the complete application as its stored workspace owner. */
export const GET = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		if (new URL(request.url).search) throw httpError("BAD_REQUEST");
		return json(
			await previewApplicationRemoval(
				await requireWorkspacePrincipal(request.headers, env),
				await context.params,
				env,
			),
		);
	});

/** Remove all environments together after rechecking the owner's preview. */
export const DELETE = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		if (new URL(request.url).search) throw httpError("BAD_REQUEST");
		return json(
			await removeUnusedApplication(
				await requireWorkspacePrincipal(request.headers, env),
				await context.params,
				await consoleBody(request),
				env,
			),
		);
	});
