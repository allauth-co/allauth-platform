import { redirect } from "next/navigation";
import { ManagedServices } from "@/components/console/managed-services";
import { requireConsolePageScope } from "@/lib/console/page-scope";

export default async function Page({
	searchParams,
}: {
	searchParams: Promise<{ project?: string; workspace?: string }>;
}) {
	const { project, workspace } = await searchParams;
	if (project !== undefined || workspace !== undefined)
		redirect("/admin/platform/services");
	await requireConsolePageScope(undefined);
	return <ManagedServices />;
}
