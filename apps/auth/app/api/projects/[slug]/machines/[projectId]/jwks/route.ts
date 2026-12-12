import { machineVerificationKeys } from "@/lib/machines/routes";

export async function GET(
	_request: Request,
	context: { params: Promise<{ slug: string; projectId: string }> },
) {
	const { slug, projectId } = await context.params;
	return machineVerificationKeys(slug, projectId);
}
