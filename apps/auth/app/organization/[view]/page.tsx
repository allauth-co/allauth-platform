import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { PageHeading } from "@/components/console/common";
import { HostedOrganizationDetail } from "@/components/hosted-organization-detail";
import { portalSession } from "@/lib/domains/hosting";
export default async function Page({
	params,
}: {
	params: Promise<{ view: string }>;
}) {
	const { view } = await params;
	if (
		view !== "settings" &&
		view !== "people" &&
		view !== "teams" &&
		view !== "roles"
	)
		notFound();
	const session = await portalSession(await headers());
	if (!session) redirect("/sign-in");
	return (
		<div className="account-page account-surface">
			<PageHeading
				title="Organization"
				description="Manage organization settings, members, teams and access roles."
			/>
			<HostedOrganizationDetail view={view} />
		</div>
	);
}
