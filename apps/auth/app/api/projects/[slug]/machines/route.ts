import { machineRequest } from "@/lib/machines/routes";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return machineRequest(request, (await context.params).slug);
}
