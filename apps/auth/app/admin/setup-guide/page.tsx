import { ConsoleSetupGuide } from "@/components/console/setup-guide";
import type { ControlPageProps } from "@/components/control/helpers";
import { projectFromSearch } from "@/components/control/helpers";
import { getAuthEnvironment } from "@/lib/auth-environment";
import { authOrigin } from "@/lib/configuration";

export default async function Page({ searchParams }: ControlPageProps) {
	const { project, workspace } = await searchParams;
	return (
		<ConsoleSetupGuide
			serviceOrigin={authOrigin(await getAuthEnvironment())}
			key={projectFromSearch(project) || "unselected"}
			project={projectFromSearch(project)}
			workspace={projectFromSearch(workspace)}
		/>
	);
}
