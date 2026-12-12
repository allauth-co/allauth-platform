import { templateVerificationKeys } from "@/lib/jwt-templates/admin";

export async function GET(
	_request: Request,
	context: { params: Promise<{ slug: string; projectId: string }> },
) {
	const { slug, projectId } = await context.params;
	return templateVerificationKeys(slug, projectId);
}
