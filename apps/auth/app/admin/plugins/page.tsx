import Link from "next/link";
import { redirect } from "next/navigation";
import { requireConsolePageScope } from "@/lib/console/page-scope";
import { runtimeInventory } from "@/lib/features/runtime-status";
import { featureStatusLabels } from "@/lib/features/status";

export const dynamic = "force-dynamic";

export default async function PluginsPage({
	searchParams,
}: {
	searchParams: Promise<{
		project?: string | string[];
		workspace?: string | string[];
	}>;
}) {
	const { project, workspace } = await searchParams;
	const { env, selected } = await requireConsolePageScope(project);
	if (workspace !== undefined && workspace !== selected?.workspaceId)
		redirect("/admin/workspaces");
	const features = await runtimeInventory(env, selected);
	const scope = selected
		? "?" +
			new URLSearchParams({
				project: selected.slug,
				workspace: selected.workspaceId,
			})
		: "";
	const integrations = selected
		? "/admin/integrations" + scope
		: "/admin/platform/services";
	return (
		<section className="space-y-5">
			<div>
				<h2 className="text-xl font-semibold">Authentication plugins</h2>
				<p className="mt-1 text-sm text-muted-foreground">
					{selected
						? selected.name + " · " + selected.environment
						: "AllAuth platform"}{" "}
					· {features.length} features
				</p>
				<p className="mt-2 text-sm text-muted-foreground">
					Statuses reflect saved settings and current service allowances. Test
					external providers in Development before enabling them in Production.
				</p>
			</div>
			<nav
				className="flex flex-wrap gap-4 text-sm font-medium"
				aria-label="Feature settings"
			>
				<Link href={integrations} className="underline">
					{selected ? "Integrations" : "Managed services"}
				</Link>
				<Link href={"/admin/configure" + scope} className="underline">
					Authentication
				</Link>
				<Link href={"/admin/applications" + scope} className="underline">
					OAuth applications
				</Link>
				<Link href={"/admin/organizations" + scope} className="underline">
					Organizations
				</Link>
			</nav>
			<div className="overflow-x-auto rounded-lg border">
				<table className="w-full text-left text-sm">
					<thead className="bg-muted/50">
						<tr>
							<th className="p-4" scope="col">
								Feature
							</th>
							<th className="p-4" scope="col">
								Status
							</th>
							<th className="min-w-72 p-4" scope="col">
								Availability
							</th>
						</tr>
					</thead>
					<tbody>
						{features.map((feature) => (
							<tr key={feature.id} className="border-t align-top">
								<th scope="row" className="p-4 font-medium">
									{feature.name}
									{feature.installed && feature.package !== "AllAuth" && (
										<span className="mt-1 block text-xs font-normal text-muted-foreground">
											{feature.package}
										</span>
									)}
								</th>
								<td className="whitespace-nowrap p-4">
									{featureStatusLabels[feature.status]}
								</td>
								<td className="p-4 text-muted-foreground">{feature.detail}</td>
							</tr>
						))}
					</tbody>
				</table>
			</div>
		</section>
	);
}
