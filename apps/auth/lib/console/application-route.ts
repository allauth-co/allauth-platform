import { apiResponse, json } from "../api";
import { httpError } from "../http-error";
import { withProjectApplicationConsole } from "../projects/runtime";

/** Run OAuth application management under the selected project's writer lease. */
export function consoleApplicationRoute(request: Request, slug: string) {
	return apiResponse((selectWorkspace) =>
		withProjectApplicationConsole(slug, async (manage, _env, project) => {
			selectWorkspace(project.workspaceId);
			if (!manage) throw httpError("SERVICE_UNAVAILABLE");
			return json(await manage(request));
		}),
	);
}
