"use client";

import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { useState } from "react";
import { createControlRequest } from "@/components/control/api";
import { controlQueryScope } from "@/components/control/helpers";
import { AppSelect, AppSelectOption } from "@/components/ui/app-select";
import { Button } from "@/components/ui/button";
import type { AttemptPage, AuthAttempt } from "@/lib/control/attempt-queries";
import {
	Badge,
	CopyValue,
	DateText,
	PageHeading,
	Pagination,
	StateMessage,
} from "./common";

const sources = {
	attempt: "Recorded attempt",
	session: "Matched user and session",
	single: "Unlinked event",
};
const statuses = {
	success: "Success",
	failure: "Failed",
	blocked: "Blocked",
	incomplete: "Incomplete",
};
const events: Record<string, string> = {
	"auth.sign-in": "Sign-in",
	"auth.mfa-required": "Second factor requested",
	"auth.session-task-required": "Sign-in task requested",
	"auth.session-task-completed": "Sign-in tasks completed",
	"auth.sms-factor-verified": "SMS factor verified",
	"mfa.enrollment-started": "Authenticator setup",
	"mfa.verified": "Authenticator verification",
	"auth.phone-verified": "Phone verified",
	"user.created": "Account created",
	"account.linked": "Account linked",
	"session.created": "Session created",
	"security.sign-in-failed": "Security check failed",
};

function Timeline({ item }: { item: AuthAttempt }) {
	return (
		<details>
			<summary className="cursor-pointer">
				{item.kind === "sign-up" ? "Sign-up" : "Sign-in"} · {item.count}{" "}
				{item.count === 1 ? "event" : "events"}
			</summary>
			<ol className="my-3 space-y-3">
				{item.steps.map((step) => (
					<li key={step.id} className="text-xs">
						<div>
							{events[step.type] ?? step.type}
							{step.method ? " · " + step.method : ""} ·{" "}
							{statuses[step.outcome]}
						</div>
						<DateText value={step.createdAt} time />
						<CopyValue
							label={"Copy event ID for " + step.type}
							value={step.id}
						/>
					</li>
				))}
			</ol>
			{item.count > item.steps.length && (
				<p>Showing the first {item.steps.length} events.</p>
			)}
		</details>
	);
}

/** Show only the server's scoped, retained groups. Never correlate cached log pages in the browser. */
export function AttemptLogs({
	project,
	children,
}: {
	project?: string;
	children: ReactNode;
}) {
	const [offset, setOffset] = useState(0);
	const [kind, setKind] = useState("all");
	const [status, setStatus] = useState("");
	const [userId, setUserId] = useState("");
	const params = new URLSearchParams({
		scope: "admin",
		kind,
		limit: "25",
		offset: String(offset),
	});
	if (status) params.set("status", status);
	if (userId) params.set("userId", userId);
	const request = createControlRequest(project);
	const query = useQuery({
		queryKey: [
			...controlQueryScope(project),
			"auth-attempts",
			params.toString(),
		],
		queryFn: ({ signal }) =>
			request<AttemptPage>(`logs/attempts?${params}`, { signal }),
		retry: false,
		gcTime: 0,
	});
	const data = query.error ? undefined : query.data;
	return (
		<>
			<PageHeading
				title="Logs"
				description="Review recorded sign-in and sign-up steps. An incomplete attempt has no recorded result. Older events may appear separately."
			>
				<Button
					type="button"
					size="sm"
					variant="outline"
					aria-label="Refresh attempts"
					disabled={query.isFetching}
					onClick={() => void query.refetch()}
				>
					<RefreshCw size={14} />
				</Button>
			</PageHeading>
			{children}
			<div className="console-toolbar">
				<div className="console-toolbar-group">
					<AppSelect
						className="console-select"
						aria-label="Attempt type"
						value={kind}
						onValueChange={(value) => {
							setKind(value);
							setOffset(0);
						}}
					>
						<AppSelectOption value="all">All attempts</AppSelectOption>
						<AppSelectOption value="sign-in">Sign-in</AppSelectOption>
						<AppSelectOption value="sign-up">Sign-up</AppSelectOption>
					</AppSelect>
					<AppSelect
						className="console-select"
						aria-label="Attempt outcome"
						value={status}
						onValueChange={(value) => {
							setStatus(value);
							setOffset(0);
						}}
					>
						<AppSelectOption value="">All outcomes</AppSelectOption>
						{Object.entries(statuses).map(([value, label]) => (
							<AppSelectOption key={value} value={value}>
								{label}
							</AppSelectOption>
						))}
					</AppSelect>
					<form
						className="flex items-center gap-2"
						onSubmit={(event) => {
							event.preventDefault();
							setUserId(
								String(
									new FormData(event.currentTarget).get("userId") ?? "",
								).trim(),
							);
							setOffset(0);
						}}
					>
						<input
							className="rounded-md border bg-transparent p-2 text-xs"
							type="search"
							aria-label="Exact user ID"
							name="userId"
							placeholder="Exact user ID"
							maxLength={160}
						/>
						<Button type="submit" size="sm" variant="outline">
							Apply
						</Button>
					</form>
				</div>
				{data && (
					<span className="text-xs text-muted-foreground">
						Last {data.retentionDays} days
					</span>
				)}
			</div>
			<div className="console-table-wrap">
				<table className="console-table">
					<thead>
						<tr>
							<th>Attempt</th>
							<th>Result</th>
							<th>User ID</th>
							<th>Last event</th>
						</tr>
					</thead>
					<tbody>
						{data?.attempts.map((item) => (
							<tr key={item.id}>
								<td>
									<Timeline item={item} />
									<span className="console-log-description">
										{sources[item.link]}
									</span>
								</td>
								<td>
									<Badge
										tone={
											item.status === "success"
												? "success"
												: item.status === "incomplete"
													? "neutral"
													: "danger"
										}
									>
										{statuses[item.status]}
									</Badge>
								</td>
								<td>
									<span className="console-id">{item.userId ?? "—"}</span>
								</td>
								<td>
									<DateText value={item.lastAt} time />
								</td>
							</tr>
						))}
					</tbody>
				</table>
				<StateMessage
					loading={query.isPending}
					error={query.error}
					empty={data?.attempts.length === 0}
				>
					No recorded attempts match this view.
				</StateMessage>
			</div>
			{data && (
				<Pagination
					total={data.total}
					offset={offset}
					count={data.attempts.length}
					onOffset={setOffset}
					busy={query.isFetching}
				/>
			)}
			<p className="my-3 text-xs text-muted-foreground">
				Counts reflect the groups shown. Sign-up success means an account was
				created. A required challenge can remain incomplete after cancellation
				or expiry.
			</p>
		</>
	);
}
