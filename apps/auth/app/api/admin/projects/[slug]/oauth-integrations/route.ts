import { oauthAdministration } from "@/lib/managed/oauth-admin";

export async function GET(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return oauthAdministration(request, (await context.params).slug);
}
export const PATCH = GET;
