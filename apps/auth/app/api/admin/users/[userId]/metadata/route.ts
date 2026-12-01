import { consoleUserRoute } from "@/lib/console/user-route";

export const PATCH = async (
	request: Request,
	context: { params: Promise<{ userId: string }> },
) => {
	const { userId } = await context.params;
	return consoleUserRoute(request, { operation: "metadata", userId });
};
