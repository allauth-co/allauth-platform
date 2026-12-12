"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { createControlRequest } from "@/components/control/api";
import { controlQueryScope } from "@/components/control/helpers";
import { AppSelect, AppSelectOption } from "@/components/ui/app-select";
import type {
	RetentionHistory,
	UserHistory,
} from "@/lib/control/analytics-history";
import type {
	AnalyticsEntity,
	AnalyticsRange,
} from "@/lib/control/analytics-types";
import { StateMessage } from "./common";

const shortDate = (value: string) =>
	new Date(value).toLocaleDateString(undefined, {
		day: "numeric",
		month: "short",
		timeZone: "UTC",
	});
const percent = new Intl.NumberFormat(undefined, {
	style: "percent",
	maximumFractionDigits: 1,
});

/** Compare equally aged users or organizations regardless of the trend chart's bucket size. */
export function RetentionTable({
	project,
	entity,
	from,
	to,
}: {
	project?: string;
	entity: AnalyticsEntity;
	from: string;
	to: string;
}) {
	const request = createControlRequest(project);
	const params = new URLSearchParams({ report: "retention", entity, from, to });
	const query = useQuery({
		queryKey: [...controlQueryScope(project), "retention", entity, from, to],
		queryFn: ({ signal }) =>
			request<RetentionHistory>(`analytics/history?${params}`, { signal }),
		retry: false,
	});
	const data = query.isError ? undefined : query.data;
	return (
		<section className="console-card mt-5">
			<div className="console-card-heading">
				<div>
					<h2>
						Retention by {entity === "users" ? "sign-up" : "creation"} week
					</h2>
					<p>
						Share of new {entity} with authentication activity in each week
						after creation.
					</p>
				</div>
			</div>
			<StateMessage loading={query.isPending} error={query.error} />
			{data && (
				<>
					<div className="console-card-body space-y-2 text-xs text-muted-foreground">
						<p>
							{from} to {to} UTC · First full collection day{" "}
							{data.firstCompleteDay} · Cutoff {data.through}
						</p>
						<p>
							Each row includes all new {entity}, even those later deleted or
							never active. Week 1 covers days 1–7 after creation. The creation
							day is excluded.
						</p>
						<p>
							Pending means the full week has yet to finish for everyone in that
							row. Unknown means history is incomplete. A dash means no new{" "}
							{entity}.
						</p>
					</div>
					<div className="console-table-wrap max-h-[32rem] overflow-auto">
						<table className="console-table tabular-nums">
							<caption className="sr-only">
								Weekly retention of new {entity} in UTC
							</caption>
							<thead className="sticky top-0">
								<tr>
									<th scope="col">Created</th>
									<th scope="col">New {entity}</th>
									{data.cohorts[0]?.cells.map(({ week }) => (
										<th scope="col" key={week}>
											Week {week}
											<span className="block font-normal">
												Days {week * 7 - 6}–{week * 7}
											</span>
										</th>
									))}
								</tr>
							</thead>
							<tbody>
								{data.cohorts.map((row) => (
									<tr key={row.from}>
										<th
											scope="row"
											className="text-left font-medium whitespace-nowrap"
										>
											{shortDate(row.from)} – {shortDate(row.to)}
										</th>
										<td>
											{row.size?.toLocaleString() ??
												(row.from < data.firstCompleteDay
													? "Unknown"
													: "Pending")}
										</td>
										{row.cells.map(({ week, status, retained }) => (
											<td key={week}>
												{retained !== null && row.size ? (
													<>
														<strong>
															{percent.format(retained / row.size)}
														</strong>{" "}
														<span className="text-muted-foreground">
															({retained.toLocaleString()})
														</span>
													</>
												) : (
													<span className="text-muted-foreground">
														{status === "empty"
															? "—"
															: status === "pending"
																? "Pending"
																: "Unknown"}
													</span>
												)}
											</td>
										))}
									</tr>
								))}
							</tbody>
						</table>
					</div>
				</>
			)}
		</section>
	);
}

type ActivityDay = UserHistory["days"][number];
const sourceNames = {
	"sign-in": "Sign-in",
	session: "Valid session check",
	mutation: "Authenticated action",
};
function describeDay({ day, status, sources }: ActivityDay) {
	if (status === "before-account") return day + " · Before account creation";
	if (status === "unknown") return day + " · History unavailable";
	const coverage =
		status === "in-progress"
			? " · In progress"
			: status === "partial"
				? " · Partial day"
				: "";
	return (
		day +
		coverage +
		" · " +
		(sources.length
			? sources.map((source) => sourceNames[source]).join(", ")
			: "No activity recorded")
	);
}
const weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const arrows: Record<string, number> = {
	ArrowLeft: -1,
	ArrowRight: 1,
	ArrowDown: 7,
	ArrowUp: -7,
};

function Calendar({ data }: { data: UserHistory }) {
	const [selected, select] = useState<string>();
	const active =
		data.days.find((day) => day.day === selected) ?? data.days.at(-1);
	const complete = data.days.filter((day) => day.status === "complete");
	const offset = (new Date(data.from).getUTCDay() + 6) % 7;
	return (
		<div className="text-xs space-y-3">
			<p>
				{data.from} to {data.to} UTC · First full collection day{" "}
				{data.firstCompleteDay}
			</p>
			<p>
				{complete.length
					? `Active on ${complete.filter((day) => day.sources.length).length} of ${complete.length} complete days`
					: "No complete days in this range"}
			</p>
			<div className="grid grid-cols-7 gap-1 text-center max-h-96 overflow-auto p-1">
				{weekdays.map((day) => (
					<span
						className="text-muted-foreground sticky top-0 bg-background py-1"
						key={day}
					>
						{day}
					</span>
				))}
				{data.days.map((entry, index) => {
					const { day, status, sources } = entry;
					const label = describeDay(entry);
					const value = Number(day.slice(-2));
					const marker =
						status === "before-account"
							? "–"
							: status === "unknown"
								? "?"
								: status !== "complete"
									? "*"
									: "";
					return (
						<button
							key={day}
							type="button"
							title={label}
							aria-label={label}
							tabIndex={day === active?.day ? 0 : -1}
							aria-pressed={day === active?.day}
							onClick={() => select(day)}
							onKeyDown={(event) => {
								const jump = arrows[event.key];
								if (!jump) return;
								event.preventDefault();
								const next = data.days[index + jump];
								if (next) {
									select(next.day);
									event.currentTarget.parentElement
										?.querySelectorAll("button")
										[index + jump]?.focus();
								}
							}}
							style={index === 0 ? { gridColumnStart: offset + 1 } : undefined}
							className={`rounded min-h-9 scroll-mt-7 p-1 tabular-nums aria-pressed:ring-2 aria-pressed:ring-foreground focus-visible:ring-2 focus-visible:ring-foreground ${sources.length ? "bg-emerald-700 text-white" : status === "complete" ? "bg-muted" : "border border-dashed text-muted-foreground"}`}
						>
							{index === 0 || value === 1 ? shortDate(day) : value}
							{marker}
							{sources.length > 0 && (
								<span aria-hidden="true" className="block">
									●
								</span>
							)}
						</button>
					);
				})}
			</div>
			<p className="text-muted-foreground">
				● Active · * Partial day or today · ? Unknown · – Before account
				creation
			</p>
			<p className="text-muted-foreground">
				Select a day or use the arrow keys to see recorded activity.
			</p>
			<p aria-live="polite" className="font-medium">
				{active && describeDay(active)}
			</p>
		</div>
	);
}

/** Show daily source flags independently of audit event pagination and retention. */
export function UserActivityCalendar({
	project,
	userId,
}: {
	project?: string;
	userId: string;
}) {
	const today = new Date().toISOString().slice(0, 10);
	const [end, setEnd] = useState(today);
	const [range, setRange] = useState<AnalyticsRange>("30d");
	const request = createControlRequest(project);
	const params = new URLSearchParams({
		report: "user",
		userId,
		range,
		end: end || today,
	});
	const query = useQuery({
		queryKey: [
			...controlQueryScope(project),
			"user-activity",
			userId,
			range,
			end || today,
		],
		queryFn: ({ signal }) =>
			request<UserHistory>(`analytics/history?${params}`, { signal }),
		retry: false,
	});
	return (
		<section className="mb-6 border-b pb-5">
			<h3 className="mb-3 font-medium">Authentication activity</h3>
			<div className="flex flex-wrap items-center gap-2 mb-4">
				<label htmlFor="activity-range" className="text-xs">
					Range
				</label>
				<AppSelect
					id="activity-range"
					className="console-select"
					value={range}
					onValueChange={(value) => setRange(value as AnalyticsRange)}
				>
					<AppSelectOption value="7d">7 days</AppSelectOption>
					<AppSelectOption value="30d">30 days</AppSelectOption>
					<AppSelectOption value="90d">90 days</AppSelectOption>
					<AppSelectOption value="6m">6 months</AppSelectOption>
				</AppSelect>
				<label htmlFor="activity-end" className="text-xs">
					Ending
				</label>
				<input
					id="activity-end"
					type="date"
					max={today}
					className="console-select"
					value={end}
					onChange={(event) => setEnd(event.target.value)}
				/>
			</div>
			<StateMessage loading={query.isPending} error={query.error} />
			{!query.isError && query.data && <Calendar data={query.data} />}
		</section>
	);
}
