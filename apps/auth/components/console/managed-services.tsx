"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import type { Budget, ServicePolicy } from "@/lib/managed/policy";
import type { serviceUsage } from "@/lib/managed/storage";
import { Badge, managementRequest, PageHeading, StateMessage } from "./common";
import { JwtTemplates } from "./jwt-templates";
import { Machines } from "./machines";
import { OAuthIntegrations } from "./oauth-integrations";
import { TenantBillingSettings } from "./tenant-billing";

type Configuration = {
	selfHosted: boolean;
	ready: ServicePolicy;
	environment: { version: number; policy: ServicePolicy };
	usage: Awaited<ReturnType<typeof serviceUsage>>;
	budget?: { version: number; policy: Budget };
};
const options = [
	[
		"sms",
		"SMS sign-in",
		"Let existing users verify a number in account security. Their MFA requirements stay in effect.",
	],
	[
		"challenge",
		"Bot challenges",
		"Require Turnstile before email registration and SMS code requests. Check that your app renders the challenge before enabling it.",
	],
	[
		"travel",
		"Impossible travel alerts",
		"Report unlikely travel between sign-ins using the operator’s local location database.",
	],
] as const;
const units = { sms: "SMS requests", challenge: "Challenge checks" };

export function ManagedServices({ project }: { project?: string }) {
	const path = project
		? "/api/admin/projects/" + encodeURIComponent(project) + "/services"
		: "/api/admin/platform/services";
	const client = useQueryClient();
	const key = ["managed-services", path];
	const { data, error, isPending, refetch } = useQuery({
		queryKey: key,
		queryFn: () => managementRequest<Configuration>(path),
	});
	const [saving, setSaving] = useState(false);
	async function save(
		event: FormEvent<HTMLFormElement>,
		target: "environment" | "budget",
	) {
		event.preventDefault();
		if (!data || saving) return;
		const form = new FormData(event.currentTarget);
		const policy =
			target === "budget"
				? Object.fromEntries(
						Object.keys(units).map((kind) => [
							kind,
							Object.fromEntries(
								["free", "pro", "total"].map((tier) => [
									tier,
									Number(form.get(kind + tier)),
								]),
							),
						]),
					)
				: Object.fromEntries(options.map(([kind]) => [kind, form.has(kind)]));
		setSaving(true);
		try {
			const result = await managementRequest<Configuration>(path, {
				method: "PATCH",
				body: JSON.stringify({
					target,
					version: data[target]?.version,
					policy,
				}),
			});
			client.setQueryData(key, result);
			toast.success("Service settings saved");
		} catch (failure) {
			toast.error(
				failure instanceof Error
					? failure.message
					: "Could not save service settings",
			);
			await refetch();
		} finally {
			setSaving(false);
		}
	}
	return (
		<div className="space-y-6">
			<PageHeading
				title={project ? "Integrations" : "Managed services"}
				description={
					project
						? "Service settings apply to " +
							project +
							" only. Usage is shared across the workspace."
						: "Manage platform sign-in and service allowances."
				}
			>
				<Button variant="outline" type="button" onClick={() => void refetch()}>
					Refresh
				</Button>
			</PageHeading>
			<StateMessage loading={isPending} error={error} />
			{data && (
				<>
					<section className="console-card">
						<div className="console-card-heading">
							<h2>Sign-in and monitoring</h2>
						</div>
						<form
							key={data.environment.version}
							onSubmit={(event) => void save(event, "environment")}
							className="console-card-body space-y-4"
						>
							{options.map(([kind, label, note]) => (
								<label key={kind} className="flex items-start gap-3">
									<input
										type="checkbox"
										className="mt-1"
										name={kind}
										defaultChecked={data.environment.policy[kind]}
										disabled={
											!data.ready[kind] && !data.environment.policy[kind]
										}
									/>
									<span className="flex-1">
										<strong>{label}</strong>
										<span className="block text-sm text-muted-foreground">
											{note}
										</span>
									</span>
									<Badge>
										{data.ready[kind] ? "Configured" : "Needs operator setup"}
									</Badge>
								</label>
							))}
							<Button type="submit" disabled={saving}>
								Save settings
							</Button>
						</form>
					</section>
					<section className="console-card">
						<div className="console-card-heading">
							<h2>Monthly usage</h2>
						</div>
						<div className="console-card-body space-y-3">
							{(["sms", "challenge"] as const).map((kind) => {
								const counter = data.usage[kind];
								return (
									<p
										className="flex flex-wrap justify-between gap-2"
										key={kind}
									>
										<strong>{units[kind]}</strong>
										<span>
											{counter.used}{" "}
											{counter.limit !== null && "of " + counter.limit}{" "}
											{!counter.available && " · Limit reached"}{" "}
											{counter.globalUsed !== undefined &&
												!data.selfHosted &&
												" · " + counter.globalUsed + " across AllAuth"}
										</span>
									</p>
								);
							})}
							<p className="text-sm text-muted-foreground">
								Resets on {data.usage.resetsAt.slice(0, 10)} at midnight UTC.{" "}
								{data.selfHosted
									? "Provider charges are managed by your operator."
									: "No overage charges. Other sign-in methods remain available at the limit."}
							</p>
						</div>
					</section>
					<OAuthIntegrations project={project} />
					{project && <Machines key={project} project={project} />}
					{project && <JwtTemplates project={project} />}
					{project && <TenantBillingSettings project={project} />}
					{data.budget && (
						<form
							className="console-card"
							key={data.budget.version}
							onSubmit={(event) => void save(event, "budget")}
						>
							<div className="console-card-heading">
								<h2>Hosted service budgets</h2>
							</div>
							<div className="console-card-body space-y-4">
								<p className="text-sm">
									Set monthly request limits per workspace and for the entire
									deployment. Zero stops new requests. Attempts count even if
									the provider fails. Prices vary by provider and destination.
								</p>
								{(["sms", "challenge"] as const).map((kind) => (
									<fieldset key={kind} className="grid gap-4 md:grid-cols-3">
										<legend className="mb-2 font-medium">{units[kind]}</legend>
										{(["free", "pro", "total"] as const).map((tier) => (
											<label key={tier} className="grid gap-1 text-sm">
												{
													{
														free: "Free",
														pro: "Pro",
														total: "Deployment total",
													}[tier]
												}
												<input
													required
													type="number"
													name={kind + tier}
													min="0"
													max="1000000000"
													defaultValue={data.budget?.policy[kind][tier]}
													className="rounded-md border bg-transparent p-2"
												/>
											</label>
										))}
									</fieldset>
								))}
								<Button type="submit" disabled={saving}>
									Save budgets
								</Button>
							</div>
						</form>
					)}
				</>
			)}
		</div>
	);
}
