import { manageIntegration } from "@/lib/tenant-billing/configuration";

async function handle(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return manageIntegration(request, (await context.params).slug);
}
export const GET = handle;
export const PATCH = handle;
