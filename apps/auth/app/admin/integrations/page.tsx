import { redirect } from "next/navigation";
import { ManagedServices } from "@/components/console/managed-services";
import { requireConsolePageScope } from "@/lib/console/page-scope";

export default async function Page({
	searchParams,
}: {
	searchParams: Promise<{
		project?: string | string[];
		workspace?: string | string[];
	}>;
}) {
	const { project, workspace } = await searchParams;
	if (!project) redirect("/admin/workspaces");
	const { selected } = await requireConsolePageScope(project);
	if (
		!selected ||
		(workspace !== undefined && selected.workspaceId !== workspace)
	)
		redirect("/admin/workspaces");
	return <ManagedServices key={selected.slug} project={selected.slug} />;
}
