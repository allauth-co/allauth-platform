import { registrationAdministration } from "@/lib/projects/registration-admin";

export async function GET(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return registrationAdministration(request, (await context.params).slug);
}
export const POST = GET;
