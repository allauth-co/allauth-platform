import { organizationKeyRequest } from "@/lib/machines/routes";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return organizationKeyRequest(request, (await context.params).slug);
}
