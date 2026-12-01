import { json, platformApiRoute, requireSameOrigin } from "@/lib/api";
import { verifyProjectDomains } from "@/lib/domains/repository";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";
import { updateProjectBrokerRedirects } from "@/lib/workspaces/broker";

export const POST = (
	request: Request,
	context: { params: Promise<{ slug: string; domainId: string }> },
) =>
	platformApiRoute(request, async (env) => {
		requireSameOrigin(request, env);
		const { slug, domainId } = await context.params;
		const principal = await requireWorkspacePrincipal(request.headers, env);
		return json(
			await verifyProjectDomains(principal, slug, domainId, env, {
				onRoutingChanged: (project, database) =>
					updateProjectBrokerRedirects(principal, project, [], env, database),
			}),
		);
	});
