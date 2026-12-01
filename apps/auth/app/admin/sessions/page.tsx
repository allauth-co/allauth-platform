import { headers } from "next/headers";
import type { ControlPageProps } from "@/components/control/helpers";
import { projectFromSearch } from "@/components/control/helpers";
import { ControlSessions } from "@/components/control/sessions";
import { getAuthEnvironment } from "@/lib/auth-environment";
import { requireWorkspacePrincipal } from "@/lib/workspaces/authorization";

export default async function SessionsPage({ searchParams }: ControlPageProps) {
	const project = projectFromSearch((await searchParams).project);
	const session =
		project === undefined
			? await requireWorkspacePrincipal(
					await headers(),
					await getAuthEnvironment(),
				)
			: null;
	return (
		<ControlSessions
			key={project ?? "__platform"}
			project={project}
			currentSessionId={session?.session.id}
		/>
	);
}
