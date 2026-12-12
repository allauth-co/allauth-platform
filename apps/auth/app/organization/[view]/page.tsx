import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { PageHeading } from "@/components/console/common";
import { HostedOrganizationDetail } from "@/components/hosted-organization-detail";
import { getAuthEnvironment } from "@/lib/auth-environment";
import { portalSessionContext } from "@/lib/domains/hosting";
import { projectRegistryPool } from "@/lib/projects/registry";
import { seatPreviewsEnabled } from "@/lib/tenant-billing/configuration";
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
	const { session, binding } = await portalSessionContext(await headers());
	if (!session) redirect("/sign-in");
	const seatPreviews =
		view === "settings" &&
		binding?.kind === "accounts" &&
		binding.project.environment === "development" &&
		session.user.emailVerified &&
		!session.session.impersonatedBy &&
		!session.user.banned &&
		(await seatPreviewsEnabled(
			binding.project,
			projectRegistryPool(await getAuthEnvironment()),
		).catch(() => false));
	return (
		<div className="account-page account-surface">
			<PageHeading
				title="Organization"
				description="Manage organization settings, members, teams and access roles."
			/>
			<HostedOrganizationDetail view={view} seatPreviews={seatPreviews} />
		</div>
	);
}
