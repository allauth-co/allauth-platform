"use client";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import * as z from "zod";
import type { TaskScope } from "@/lib/projects/agent-task-scopes";
import { isTaskScope, taskCatalog } from "@/lib/projects/agent-task-scopes";
import {
	useAccountBasePath,
	useAccountRequest,
} from "./hosted-organization-client";
import { Button } from "./ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "./ui/card";

const scope = z.custom<TaskScope>(isTaskScope);
const taskSchema = z.object({
	task_id: z.uuid(),
	agent_name: z.string(),
	host_name: z.string(),
	agent_id: z.string(),
	capabilities: z.array(scope).min(1).max(3),
	executed: z.array(scope),
	reason: z.string(),
	expires_at: z.iso.datetime(),
	status: z.enum([
		"pending",
		"approved",
		"denied",
		"revoked",
		"expired",
		"completed",
	]),
});
const listSchema = z.object({
	tasks: z.array(taskSchema),
	analytics: z.object({ executions: z.number(), pending: z.number() }),
});
type Task = z.infer<typeof taskSchema>;
type Action = "approve" | "deny" | "revoke";

const descriptions = new Map(
	taskCatalog.map((entry) => [entry.name, entry.description]),
);
const statusLabels = {
	pending: "Awaiting review",
	approved: "Approved",
	denied: "Denied",
	revoked: "Revoked",
	expired: "Expired",
	completed: "Completed",
};

/** Review agent-provided reasons alongside service-controlled permissions before deciding. */
export function HostedAgentTasks({ userId }: { userId: string }) {
	const request = useAccountRequest();
	const base = useAccountBasePath();
	const [open, setOpen] = useState(false);
	const tasks = useQuery({
		queryKey: ["agent-tasks", base, userId],
		enabled: open,
		retry: false,
		gcTime: 0,
		queryFn: async ({ signal }) =>
			listSchema.parse(await request("agent/tasks", undefined, signal)),
	});
	const action = useMutation({
		mutationFn: async ({ task, choice }: { task: Task; choice: Action }) => {
			const { task_id, capabilities } = task;
			const result =
				choice === "revoke"
					? await request("agent/tasks/revoke", { task_id })
					: await request("agent/tasks/decide", {
							task_id,
							action: choice,
							capabilities,
						});
			const expected =
				choice === "revoke"
					? "revoked"
					: choice === "approve"
						? "approved"
						: "denied";
			if (!z.object({ status: z.literal(expected) }).safeParse(result).success)
				throw new Error("Could not confirm the task decision.");
		},
		onSettled: async () => {
			await tasks.refetch();
		},
	});
	const busy = tasks.isFetching || action.isPending;
	return (
		<Card>
			<CardHeader>
				<CardTitle>Agent tasks</CardTitle>
				<CardDescription>
					Review requests from connected agents and see which actions they used.
				</CardDescription>
			</CardHeader>
			<CardContent className="space-y-4 text-sm">
				<Button
					type="button"
					size="sm"
					variant="outline"
					disabled={busy}
					onClick={() => (open ? void tasks.refetch() : setOpen(true))}
				>
					{busy
						? "Loading tasks…"
						: open
							? "Refresh tasks"
							: "Review agent tasks"}
				</Button>
				{tasks.isError && (
					<p role="alert">
						Agent tasks are unavailable for this account. Refresh to try again.
					</p>
				)}
				{action.isError && (
					<p role="alert">
						The task could not be updated. Check its status and sign in again
						before approving access.
					</p>
				)}
				{open && !tasks.isError && tasks.data && (
					<>
						<p role="status" className="text-muted-foreground">
							{tasks.data.tasks.length === 0
								? "No recent requests."
								: `${tasks.data.analytics.pending} awaiting review · ${tasks.data.analytics.executions} actions used across your latest ${tasks.data.tasks.length} requests`}
						</p>
						{tasks.data.tasks.map((task) => {
							const active =
								task.status === "pending" || task.status === "approved";
							const expired =
								active && Date.parse(task.expires_at) <= Date.now();
							return (
								<article key={task.task_id} className="space-y-3 border-t pt-4">
									<div className="flex flex-wrap justify-between gap-2">
										<h4 className="break-all font-medium">
											<bdi>{task.agent_name}</bdi> on{" "}
											<bdi>{task.host_name}</bdi>
										</h4>
										<span className="text-muted-foreground">
											{expired ? "Expired" : statusLabels[task.status]}
										</span>
									</div>
									<p className="break-all text-xs text-muted-foreground">
										Agent ID {task.agent_id}
									</p>
									<p className="break-words">
										Reason from agent • <bdi>{task.reason}</bdi>
									</p>
									<ul className="list-disc space-y-1 pl-5">
										{task.capabilities.map((name) => (
											<li key={name}>
												{descriptions.get(name)}
												{task.executed.includes(name) && " Used"}
											</li>
										))}
									</ul>
									{active && !expired && (
										<>
											<p className="text-muted-foreground">
												{task.status === "pending"
													? "Respond by"
													: "Access ends by"}{" "}
												<time dateTime={task.expires_at}>
													{new Date(task.expires_at).toLocaleString()}
												</time>
												.
											</p>
											{task.status === "pending" ? (
												<>
													<p>
														Approval allows each action once for up to five
														minutes. Only approve a request you recognize.
													</p>
													<div className="flex flex-wrap gap-2">
														<Button
															type="button"
															size="sm"
															variant="outline"
															disabled={busy}
															onClick={() =>
																action.mutate({ task, choice: "deny" })
															}
														>
															Deny
														</Button>
														<Button
															type="button"
															size="sm"
															disabled={busy}
															onClick={() =>
																action.mutate({ task, choice: "approve" })
															}
														>
															Allow each action once
														</Button>
													</div>
												</>
											) : (
												<Button
													type="button"
													size="sm"
													variant="outline"
													disabled={busy}
													onClick={() =>
														action.mutate({ task, choice: "revoke" })
													}
												>
													Revoke access
												</Button>
											)}
										</>
									)}
								</article>
							);
						})}
					</>
				)}
			</CardContent>
		</Card>
	);
}
