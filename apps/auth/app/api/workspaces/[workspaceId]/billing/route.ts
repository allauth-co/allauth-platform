import { json, platformApiRoute } from "@/lib/api";
import { readWorkspaceBillingSummary } from "@/lib/billing/repository";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";

export const GET = (
	request: Request,
	context: { params: Promise<{ workspaceId: string }> },
) =>
	platformApiRoute(request, async (env) =>
		json(
			await readWorkspaceBillingSummary(
				await requireWorkspacePrincipal(request.headers, env),
				(await context.params).workspaceId,
				env,
			),
		),
	);
