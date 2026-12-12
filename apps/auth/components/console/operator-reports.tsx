"use client";

import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import type {
	OperatorAnalytics,
	OperatorLog,
	ReportEnvironment,
	WorkspaceReports,
} from "@/lib/workspaces/operator-reports";
import { managementRequest, StateMessage } from "./common";
import type { WorkspaceDetail } from "./workspace-client";
import { useConsoleWorkspaceDetail, workspacePath } from "./workspace-client";

/** Show delegated reports only in an accessible workspace's Team view. */
export function WorkspaceReportPanel() {
	const params = useSearchParams();
	const id =
		params.getAll("workspace").length === 1
			? (params.get("workspace") ?? undefined)
			: undefined;
	const team = !params.has("tab") || params.get("tab") === "team";
	const detail = useConsoleWorkspaceDetail(id, team);
	if (
		!team ||
		!id ||
		detail.isError ||
		detail.data?.workspace.id !== id ||
		detail.data.workspace.protected
	)
		return null;
	return <WorkspaceReportAccess key={id} detail={detail.data} />;
}

const privateQuery = {
	retry: false,
	gcTime: 0,
	refetchInterval: 60_000,
	refetchOnWindowFocus: "always",
} as const;

/** A new workspace member has no report access until a manager selects an environment and permission. */
export function WorkspaceReportAccess({ detail }: { detail: WorkspaceDetail }) {
	const path = workspacePath(detail.workspace.id) + "/reports";
	const [selected, setSelected] = useState("");
	const [member, setMember] = useState("");
	const [notice, setNotice] = useState("");
	const query = useQuery({
		...privateQuery,
		queryKey: ["workspace-reports", path],
		queryFn: ({ signal }) =>
			managementRequest<WorkspaceReports>(path, { signal }),
	});
	const data = query.isError ? undefined : query.data;
	const environment =
		data?.environments.find((item) => item.id === selected) ??
		data?.environments[0];
	const members = detail.members.filter((item) => item.role === "member");
	const memberId =
		members.find((item) => item.id === member)?.id ?? members[0]?.id;
	const grant = data?.grants.find(
		(item) =>
			item.memberId === memberId && item.environmentId === environment?.id,
	);
	return (
		<section className="console-card mt-6">
			<div className="console-card-heading">
				<div>
					<h2>Read-only reports</h2>
					<p>
						Each environment has separate permissions for aggregate
						authentication analytics and redacted audit events.
					</p>
				</div>
			</div>
			<div className="console-card-body space-y-5">
				<StateMessage loading={query.isPending} error={query.error} />
				{data && !environment && (
					<p className="text-sm">
						{data.manage
							? "Create an application environment to share reports."
							: "No reports have been shared with you."}
					</p>
				)}
				{data && environment && (
					<>
						<label className="grid gap-2 text-sm">
							Environment
							<select
								className="console-select"
								value={environment.id}
								onChange={(event) => {
									setSelected(event.target.value);
									setNotice("");
								}}
							>
								{data.environments.map((item) => (
									<option key={item.id} value={item.id}>
										{item.name} · {item.environment}
									</option>
								))}
							</select>
						</label>
						{data.manage &&
							detail.permissions.manage &&
							(memberId ? (
								<div className="space-y-3 border-b pb-5">
									<label className="grid gap-2 text-sm">
										Member
										<select
											className="console-select"
											value={memberId}
											onChange={(event) => {
												setMember(event.target.value);
												setNotice("");
											}}
										>
											{members.map((item) => (
												<option key={item.id} value={item.id}>
													{item.name} · {item.email}
												</option>
											))}
										</select>
									</label>
									<GrantEditor
										key={[environment.id, memberId, grant?.revision].join("/")}
										grant={grant}
										save={async (analytics, audit) => {
											setNotice("");
											await managementRequest(path, {
												method: "PATCH",
												body: JSON.stringify({
													environmentId: environment.id,
													memberId,
													analytics,
													audit,
													revision: grant?.revision ?? null,
												}),
											});
											await query.refetch();
											setNotice("Report permissions saved.");
										}}
									/>
									{notice && (
										<p role="status" className="text-sm">
											{notice}
										</p>
									)}
								</div>
							) : (
								<p className="text-sm">
									Invite a workspace member to delegate reports. Owners and
									administrators already have access.
								</p>
							))}
						<ReportReader
							key={environment.id}
							path={path}
							environment={environment}
						/>
					</>
				)}
			</div>
		</section>
	);
}

function GrantEditor({
	grant,
	save,
}: {
	grant?: WorkspaceReports["grants"][number];
	save: (analytics: boolean, audit: boolean) => Promise<void>;
}) {
	const [analytics, setAnalytics] = useState(grant?.analytics ?? false);
	const [audit, setAudit] = useState(grant?.audit ?? false);
	const [error, setError] = useState<unknown>();
	const [busy, setBusy] = useState(false);
	return (
		<form
			className="space-y-3"
			onSubmit={(event) => {
				event.preventDefault();
				setBusy(true);
				setError(undefined);
				void save(analytics, audit)
					.catch(setError)
					.finally(() => setBusy(false));
			}}
		>
			<fieldset disabled={busy} className="grid gap-2 text-sm">
				<label className="flex gap-2">
					<input
						type="checkbox"
						checked={analytics}
						onChange={(event) => setAnalytics(event.target.checked)}
					/>
					Authentication analytics
				</label>
				<label className="flex gap-2">
					<input
						type="checkbox"
						checked={audit}
						onChange={(event) => setAudit(event.target.checked)}
					/>
					Redacted audit events
				</label>
			</fieldset>
			<p className="text-xs text-muted-foreground">
				Clear both permissions to revoke access. These reports exclude user
				profiles, billing, raw logs and application controls.
			</p>
			<StateMessage error={error} />
			<Button
				disabled={
					busy ||
					(analytics === (grant?.analytics ?? false) &&
						audit === (grant?.audit ?? false))
				}
				type="submit"
			>
				Save report permissions
			</Button>
		</form>
	);
}
function ReportReader({
	path,
	environment,
}: {
	path: string;
	environment: ReportEnvironment;
}) {
	const [report, open] = useState<"analytics" | "audit">();
	return (
		<>
			<div className="flex gap-2 flex-wrap">
				{environment.analytics && (
					<Button
						variant="outline"
						type="button"
						onClick={() => open("analytics")}
					>
						View analytics
					</Button>
				)}
				{environment.audit && (
					<Button variant="outline" type="button" onClick={() => open("audit")}>
						View audit events
					</Button>
				)}
				{report && (
					<Button variant="ghost" type="button" onClick={() => open(undefined)}>
						Close report
					</Button>
				)}
			</div>
			{environment.analytics && report === "analytics" && (
				<AnalyticsReport path={path} environmentId={environment.id} />
			)}
			{environment.audit && report === "audit" && (
				<AuditReport path={path} environmentId={environment.id} />
			)}
		</>
	);
}
function useReport<T>(path: string, params: Record<string, string>) {
	const url = path + "?" + new URLSearchParams(params);
	return useQuery({
		...privateQuery,
		queryKey: ["workspace-report", url],
		queryFn: ({ signal }) => managementRequest<T>(url, { signal }),
	});
}
type ReportProps = { path: string; environmentId: string };
function AnalyticsReport({ path, environmentId }: ReportProps) {
	const [range, setRange] = useState("30d");
	const [entity, setEntity] = useState("users");
	const query = useReport<OperatorAnalytics>(path, {
		environmentId,
		report: "analytics",
		range,
		entity,
	});
	const data = query.isError ? undefined : query.data;
	return (
		<div className="space-y-3">
			<div className="flex gap-2 flex-wrap">
				<select
					aria-label="Identity group"
					className="console-select"
					value={entity}
					onChange={(event) => setEntity(event.target.value)}
				>
					<option value="users">Users</option>
					<option value="organizations">Organizations</option>
				</select>
				<select
					aria-label="Reporting period"
					className="console-select"
					value={range}
					onChange={(event) => setRange(event.target.value)}
				>
					{[7, 30, 90].map((days) => (
						<option value={days + "d"} key={days}>
							{days} days
						</option>
					))}
				</select>
			</div>
			<StateMessage loading={query.isPending} error={query.error} />
			{data && (
				<>
					<p className="text-xs text-muted-foreground">
						{data.window.from} to {data.window.to} UTC · First complete
						collection day {data.coverage.firstCompleteDay}. Today is in
						progress.
					</p>
					<dl className="grid gap-4 sm:grid-cols-3">
						{(["active", "new", "retained"] as const).map((metric) => (
							<div key={metric}>
								<dt className="capitalize text-xs">{metric}</dt>
								<dd className="text-xl font-semibold">
									{data.metrics[metric].complete
										? data.metrics[metric].value.toLocaleString()
										: "Incomplete"}
								</dd>
							</div>
						))}
					</dl>
					<p className="text-xs text-muted-foreground">
						Retained identities were active in this period and the previous
						period of equal length. Activity covers sign-ins, session checks and
						authenticated actions.
					</p>
				</>
			)}
		</div>
	);
}
function AuditReport({ path, environmentId }: ReportProps) {
	const [offset, setOffset] = useState(0);
	const query = useReport<OperatorLog>(path, {
		environmentId,
		report: "audit",
		offset: String(offset),
	});
	const data = query.isError ? undefined : query.data;
	return (
		<div className="space-y-3">
			<StateMessage loading={query.isPending} error={query.error} />
			{data && (
				<>
					<p className="text-xs text-muted-foreground">
						Most recent events first · {data.retentionDays} days of retention
					</p>
					<div className="console-table-wrap">
						<table className="console-table">
							<thead>
								<tr>
									<th scope="col">Time (UTC)</th>
									<th scope="col">Action</th>
									<th scope="col">Outcome</th>
								</tr>
							</thead>
							<tbody>
								{data.events.map((event, index) => (
									<tr key={index}>
										<td>{event.createdAt}</td>
										<td>{event.type}</td>
										<td>{event.outcome}</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
					{!data.events.length && <p>No events in the retention period.</p>}
					<div className="flex gap-2">
						<Button
							type="button"
							variant="outline"
							disabled={!offset}
							onClick={() => setOffset(offset - 25)}
						>
							Previous
						</Button>
						<Button
							type="button"
							variant="outline"
							disabled={!data.more}
							onClick={() => setOffset(offset + 25)}
						>
							Next
						</Button>
					</div>
				</>
			)}
		</div>
	);
}
