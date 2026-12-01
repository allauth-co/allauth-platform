import { consoleApplicationRoute } from "@/lib/console/application-route";
import { writePlatformConsoleApplication } from "@/lib/console/platform-application-writes";

type Context = { params: Promise<{ clientId: string }> };

async function write(
	request: Request,
	context: Context,
	operation: "update" | "delete",
) {
	const slug = new URL(request.url).searchParams.get("project");
	if (slug) return consoleApplicationRoute(request, slug);
	return writePlatformConsoleApplication(
		request,
		operation,
		(await context.params).clientId,
	);
}

export const PATCH = (request: Request, context: Context) =>
	write(request, context, "update");
export const DELETE = (request: Request, context: Context) =>
	write(request, context, "delete");
