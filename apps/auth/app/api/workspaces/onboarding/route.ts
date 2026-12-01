import { platformApiRoute } from "@/lib/api";
import { defaultWorkspaceRoute } from "@/lib/workspaces/onboarding-route";

export const POST = (request: Request) =>
	platformApiRoute(request, (env) => defaultWorkspaceRoute(request, env));
