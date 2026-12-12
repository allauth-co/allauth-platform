import { Suspense } from "react";
import { WorkspaceReportPanel } from "@/components/console/operator-reports";
import { ConsoleWorkspaces } from "@/components/console/workspaces";

export default function Page() {
	return (
		<Suspense fallback={<p>Loading workspaces…</p>}>
			<ConsoleWorkspaces />
			<WorkspaceReportPanel />
		</Suspense>
	);
}
