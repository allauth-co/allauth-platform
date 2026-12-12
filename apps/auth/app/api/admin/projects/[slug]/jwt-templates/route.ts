import { templateAdministration } from "@/lib/jwt-templates/admin";

export async function GET(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return templateAdministration(request, (await context.params).slug);
}

export const PATCH = GET;
