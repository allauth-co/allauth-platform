import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { consoleBody } from "@/lib/console/database";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import { createWorkspace, listWorkspaces } from "@/lib/workspaces/repository";

export const GET = (request: Request) =>
	platformApiRoute(request, async (env) =>
		json(
			await listWorkspaces(
				await requireWorkspacePrincipal(request.headers, env),
				env,
			),
		),
	);
export const POST = (request: Request) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		return json(
			await createWorkspace(
				await requireWorkspacePrincipal(request.headers, env),
				await consoleBody(request),
				env,
			),
			201,
		);
	});
