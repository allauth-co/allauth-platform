import { serverTenantRequest } from "@/lib/tenant-billing/routes";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return serverTenantRequest(request, (await context.params).slug);
}
