import { machineAdministration } from "@/lib/machines/routes";

export async function GET(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return machineAdministration(request, (await context.params).slug);
}
export const POST = GET;
