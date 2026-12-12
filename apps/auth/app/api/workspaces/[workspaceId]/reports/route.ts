import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { consoleBody } from "@/lib/console/database";
import { httpError } from "@/lib/http-error";
import { projectRegistryPool } from "@/lib/projects/registry";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import {
	listWorkspaceReports,
	readWorkspaceReport,
	saveWorkspaceReports,
} from "@/lib/workspaces/operator-reports";

type Context = { params: Promise<{ workspaceId: string }> };

export function GET(request: Request, context: Context) {
	return platformApiRoute(request, async (env) => {
		const { workspaceId } = await context.params;
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const params = new URL(request.url).searchParams;
		return json(
			params.size
				? await readWorkspaceReport(
						principal,
						workspaceId,
						params,
						projectRegistryPool(env),
					)
				: await listWorkspaceReports(principal, workspaceId, env),
		);
	});
}

export function PATCH(request: Request, context: Context) {
	return platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		if (new URL(request.url).search) throw httpError("BAD_REQUEST");
		return json(
			await saveWorkspaceReports(
				await requireWorkspacePrincipal(request.headers, env),
				(await context.params).workspaceId,
				await consoleBody(request),
				env,
			),
		);
	});
}
