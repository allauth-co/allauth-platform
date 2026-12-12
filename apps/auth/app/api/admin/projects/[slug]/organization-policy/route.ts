import { organizationAdministration } from "@/lib/organization-enrollment/admin";

export async function POST(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	return organizationAdministration(request, (await context.params).slug);
}
