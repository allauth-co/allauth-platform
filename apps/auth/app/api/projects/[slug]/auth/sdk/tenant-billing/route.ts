import { signedTenantRequest } from "@/lib/tenant-billing/routes";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return signedTenantRequest(request, (await context.params).slug);
}
