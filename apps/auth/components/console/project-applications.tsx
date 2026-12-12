"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import type { publicProjectApplication } from "@/lib/console/application-contract";
import {
	managementRequest,
	Pagination,
	SearchField,
	StateMessage,
} from "./common";

type Application = ReturnType<typeof publicProjectApplication>;
const pageSize = 25;

/** Workspace admins can inspect project clients. The project issuer owns changes. */
export function ProjectApplications({ project }: { project: string }) {
	const [search, setSearch] = useState("");
	const [offset, setOffset] = useState(0);
	const query = useQuery({
		queryKey: ["admin", "applications", project],
		queryFn: ({ signal }) =>
			managementRequest<{ applications: Application[] }>(
				`/api/admin/applications?${new URLSearchParams({ project })}`,
				{ signal },
			),
	});
	const term = search.trim().toLowerCase();
	const matches =
		query.data?.applications
			.filter((app) =>
				[app.client_name, app.client_id, ...(app.redirect_uris ?? [])].some(
					(value) => value?.toLowerCase().includes(term),
				),
			)
			.sort((a, b) => a.client_id.localeCompare(b.client_id)) ?? [];
	const start = Math.min(
		offset,
		Math.max(0, Math.ceil(matches.length / pageSize) - 1) * pageSize,
	);
	const visible = matches.slice(start, start + pageSize);
	return (
		<section className="space-y-4">
			<div className="flex flex-wrap items-center justify-between gap-3">
				<h2 className="text-xl font-semibold">OAuth applications</h2>
				<Button
					type="button"
					variant="outline"
					disabled={query.isFetching}
					onClick={() => void query.refetch()}
				>
					Refresh
				</Button>
			</div>
			<p className="text-sm text-muted-foreground">
				This list is read-only. To register or change clients, use a verified
				administrator session in this application environment.
			</p>
			{query.data && !query.isError && (
				<SearchField
					value={search}
					onChange={(value) => {
						setSearch(value);
						setOffset(0);
					}}
					placeholder="Search name, client ID or redirect URL…"
				/>
			)}
			<StateMessage
				loading={query.isPending}
				error={query.error}
				empty={matches.length === 0}
			>
				{term
					? "No clients match your search."
					: "No OAuth applications are registered in this environment."}
			</StateMessage>
			{!query.isError &&
				visible.map((app) => (
					<article
						key={app.client_id}
						className="space-y-2 rounded-lg border p-4 break-all text-sm"
					>
						<h3 className="font-medium">
							{app.client_name || app.client_id} ·{" "}
							{app.disabled ? "Disabled" : "Enabled"}
						</h3>
						<p>
							Client ID <code>{app.client_id}</code>
						</p>
						{app.token_endpoint_auth_method && (
							<p>Client authentication · {app.token_endpoint_auth_method}</p>
						)}
						{app.grant_types?.length ? (
							<p>Grants · {app.grant_types.join(", ")}</p>
						) : null}
						{app.scope && <p>Scopes · {app.scope}</p>}
						{app.resourceURI && <p>Resource · {app.resourceURI}</p>}
						{app.organizationIds?.length ? (
							<p>Organizations · {app.organizationIds.join(", ")}</p>
						) : null}
						{app.redirect_uris?.length ? (
							<div>
								<h4>Redirect URLs</h4>
								<ul>
									{app.redirect_uris.map((uri) => (
										<li key={uri}>
											<code>{uri}</code>
										</li>
									))}
								</ul>
							</div>
						) : null}
					</article>
				))}
			{!query.isError && matches.length > pageSize && (
				<Pagination
					total={matches.length}
					limit={pageSize}
					offset={start}
					count={visible.length}
					onOffset={setOffset}
				/>
			)}
		</section>
	);
}
