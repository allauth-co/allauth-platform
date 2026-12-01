import { consoleUserRoute } from "@/lib/console/user-route";

export const GET = (request: Request) =>
	consoleUserRoute(request, { operation: "list" });
