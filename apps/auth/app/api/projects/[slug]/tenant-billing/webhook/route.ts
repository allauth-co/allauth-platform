import { tenantWebhook } from "@/lib/tenant-billing/webhook";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return tenantWebhook(request, (await context.params).slug);
}
