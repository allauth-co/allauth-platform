import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { consoleBody } from "@/lib/console/database";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import { changeWorkspaceMember } from "@/lib/workspaces/repository";

type Context = { params: Promise<{ workspaceId: string; memberId: string }> };
export const PATCH = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		const ids = await context.params;
		return json(
			await changeWorkspaceMember(
				await requireWorkspacePrincipal(request.headers, env),
				ids.workspaceId,
				ids.memberId,
				await consoleBody(request),
				env,
			),
		);
	});
export const DELETE = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		const ids = await context.params;
		return json(
			await changeWorkspaceMember(
				await requireWorkspacePrincipal(request.headers, env),
				ids.workspaceId,
				ids.memberId,
				undefined,
				env,
			),
		);
	});
