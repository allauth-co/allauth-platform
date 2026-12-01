import { json, platformApiRoute } from "@/lib/api";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import { listWorkspaceInvitations } from "@/lib/workspaces/repository";
export const GET = (request: Request) =>
	platformApiRoute(request, async (env) =>
		json(
			await listWorkspaceInvitations(
				await requireWorkspacePrincipal(request.headers, env),
				env,
			),
		),
	);
