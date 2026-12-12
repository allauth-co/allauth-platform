import type { ControlPageProps } from "@/components/control/helpers";
import { projectFromSearch } from "@/components/control/helpers";
import { ControlOverviewPage } from "@/components/control/overview";

export default async function Page({ searchParams }: ControlPageProps) {
	const params = await searchParams;
	const project = projectFromSearch(params.project);
	return (
		<ControlOverviewPage
			key={project ?? "__platform"}
			project={project}
			workspace={project ? projectFromSearch(params.workspace) : undefined}
		/>
	);
}
