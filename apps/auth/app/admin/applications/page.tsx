import { ProjectApplications } from "@/components/console/project-applications";
import { ApplicationsManagement } from "@/components/management/applications";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "@/components/ui/card";
import { authOrigin } from "@/lib/configuration";
import { requireConsolePageScope } from "@/lib/console/page-scope";
import { publicProject } from "@/lib/projects/registry";

export default async function ApplicationsPage({
	searchParams,
}: {
	searchParams: Promise<{ project?: string | string[] }>;
}) {
	const { env: environment, selected } = await requireConsolePageScope(
		(await searchParams).project,
	);
	if (selected) {
		const record = publicProject(selected);
		return (
			<div className="space-y-6">
				<ProjectApplications key={selected.slug} project={selected.slug} />
				<Card>
					<CardHeader>
						<CardTitle>Connect {record.name}</CardTitle>
						<CardDescription>
							Use this environment’s own user store and server integration key.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4 text-sm">
						<p>
							Primary app{" "}
							<code className="break-all">{record.primaryOrigin}</code>
						</p>
						<p>
							Project auth API{" "}
							<code className="break-all">
								{authOrigin(environment)}
								{record.authPath}
							</code>
						</p>
						<p>
							Connect the React SDK through your app’s <code>/api/allauth</code>{" "}
							server route. Manage the integration key in Applications.
						</p>
					</CardContent>
				</Card>
			</div>
		);
	}
	const issuer = authOrigin(environment);
	return <ApplicationsManagement issuer={issuer} />;
}
