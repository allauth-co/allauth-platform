import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { consoleBody } from "@/lib/console/database";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import {
	deleteWorkspace,
	getWorkspace,
	updateWorkspace,
} from "@/lib/workspaces/repository";

type Context = { params: Promise<{ workspaceId: string }> };
export const GET = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) =>
		json(
			await getWorkspace(
				await requireWorkspacePrincipal(request.headers, env),
				(await context.params).workspaceId,
				env,
			),
		),
	);
export const PATCH = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		return json(
			await updateWorkspace(
				await requireWorkspacePrincipal(request.headers, env),
				(await context.params).workspaceId,
				await consoleBody(request),
				env,
			),
		);
	});
export const DELETE = (request: Request, context: Context) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		return json(
			await deleteWorkspace(
				await requireWorkspacePrincipal(request.headers, env),
				(await context.params).workspaceId,
				env,
			),
		);
	});
