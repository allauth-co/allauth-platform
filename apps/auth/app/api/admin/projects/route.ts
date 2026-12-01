// cspell:ignore Unprovisioned
import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { authOrigin } from "@/lib/configuration";
import { consoleBody } from "@/lib/console/database";
import { projectProxySecret } from "@/lib/projects/proxy";
import {
	listAuthorizedProjects,
	provisionProject,
	publicProject,
} from "@/lib/projects/registry";
import { projectInput } from "@/lib/projects/validation";
import {
	requireWorkspaceActor,
	requireWorkspacePrincipal,
	storedWorkspacePrincipal,
} from "@/lib/workspaces/authorization";
import { workspaceLimits } from "@/lib/workspaces/types";

export const GET = (request: Request) =>
	platformApiRoute(request, async (env) => {
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const { platformAdmin } = await storedWorkspacePrincipal(principal, env);
		return json({
			projects: (
				await listAuthorizedProjects(
					principal,
					env,
					new URL(request.url).searchParams.get("workspace") || undefined,
				)
			).map(publicProject),
			platformAdmin,
			limits: workspaceLimits(env),
		});
	});
export const POST = (request: Request) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		const owner = await requireWorkspacePrincipal(request.headers, env);
		const input = projectInput.parse(await consoleBody(request));
		const workspaceId = input.workspaceId;
		if (!workspaceId)
			return json({ error: "Choose a workspace for this application." }, 400);
		await requireWorkspaceActor(owner, workspaceId, env);
		if (input.primaryOrigin === authOrigin(env))
			return json({ error: "Use your app's origin." }, 400);
		const project = await provisionProject(
			input,
			undefined,
			owner.user.id,
			env,
			{
				workspaceId,
				principal: owner,
			},
		);
		return json(
			{
				project: publicProject(project),
				proxySecret: projectProxySecret(project, env),
			},
			201,
		);
	});
