import { serviceAdministration } from "@/lib/managed/admin";

export async function GET(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return serviceAdministration(request, (await context.params).slug);
}
export const PATCH = GET;
