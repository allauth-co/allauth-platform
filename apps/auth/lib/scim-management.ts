import { apiResponse } from "./api";
import { getAuthEnvironment } from "./auth-environment";
import { withPlatformIssuerRuntime } from "./platform-issuer-runtime";
import type {
	OwnedProjectSCIMConsole,
	OwnedProjectSCIMConsoleRoute,
} from "./projects/owned-project-scim-console";
import { withProjectSCIMConsole } from "./projects/runtime";

/** Keep directory changes on the writer selected for the platform or workspace. */
export function scimConsoleRoute(
	request: Request,
	route: OwnedProjectSCIMConsoleRoute,
) {
	const run = (manage?: OwnedProjectSCIMConsole) =>
		manage
			? manage(request, route)
			: Promise.resolve(
					Response.json(
						{ error: "Directory provisioning is temporarily unavailable." },
						{ status: 503 },
					),
				);
	const slug = new URL(request.url).searchParams.get("project");
	return apiResponse(async (selectWorkspace) => {
		if (slug)
			return withProjectSCIMConsole(slug, (manage, _env, project) => {
				selectWorkspace(project.workspaceId);
				return run(manage);
			});
		return withPlatformIssuerRuntime(
			await getAuthEnvironment(),
			async ({ candidate }) =>
				run((await candidate?.authEngine())?.manageSCIMConsole),
		);
	});
}
