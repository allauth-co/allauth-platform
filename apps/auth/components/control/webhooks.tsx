"use client";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type {
	ControlWebhookDelivery,
	ControlWebhookEndpoint,
} from "@/lib/control/webhook-contract";
import { Button } from "../ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "../ui/card";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { createControlRequest } from "./api";
import { controlQueryScope } from "./helpers";

export function WebhooksManagement({ project }: { project?: string }) {
	const request = createControlRequest(project);
	const queryClient = useQueryClient();
	const scope = controlQueryScope(project);
	const [url, setURL] = useState("");
	const [description, setDescription] = useState("");
	const [events, setEvents] = useState<string>();
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [secret, setSecret] = useState("");
	const [offset, setOffset] = useState(0);
	const endpoints = useQuery({
		queryKey: [...scope, "webhooks"],
		queryFn: () =>
			request<{
				endpoints: ControlWebhookEndpoint[];
				maxAttempts: number;
				supportedEventTypes?: string[];
			}>("webhooks"),
	});
	const supported = endpoints.data?.supportedEventTypes;
	const selectedEvents =
		events ??
		supported?.filter((type) => type !== "audit.redacted").join(",") ??
		"user.*,organization.*,session.*";
	const deliveries = useQuery({
		queryKey: [...scope, "deliveries", offset],
		queryFn: () =>
			request<{ deliveries: ControlWebhookDelivery[]; total: number }>(
				`webhooks/deliveries?limit=25&offset=${offset}`,
			),
		refetchInterval: 30000,
	});
	const run = async (action: () => Promise<void>) => {
		setBusy(true);
		setError("");
		try {
			await action();
			await queryClient.invalidateQueries({ queryKey: scope });
		} catch (error) {
			setError(
				error instanceof Error ? error.message : "The webhook request failed.",
			);
		} finally {
			setBusy(false);
		}
	};
	return (
		<div className="space-y-6">
			<Card>
				<CardHeader>
					<CardTitle>Webhooks</CardTitle>
					<CardDescription>
						Send signed identity events to your app. Deliveries retry up to
						eight times and remain available for 30 days.
					</CardDescription>
				</CardHeader>
				<CardContent className="space-y-5">
					<form
						className="grid gap-4 sm:grid-cols-2"
						onSubmit={(event) => {
							event.preventDefault();
							if (supported?.length === 0) return;
							void run(async () => {
								const result = await request<{ secret: string }>(
									"webhooks/create",
									{
										method: "POST",
										body: JSON.stringify({
											url,
											description,
											eventTypes: selectedEvents
												.split(",")
												.map((value) => value.trim())
												.filter(Boolean),
										}),
									},
								);
								setSecret(result.secret);
								setURL("");
							});
						}}
					>
						<div className="space-y-2">
							<Label htmlFor="webhook-url">Endpoint URL</Label>
							<Input
								id="webhook-url"
								type="url"
								value={url}
								onChange={(event) => setURL(event.target.value)}
								placeholder="https://app.example.com/api/webhooks/allauth"
								required
							/>
						</div>
						<div className="space-y-2">
							<Label htmlFor="webhook-description">Description</Label>
							<Input
								id="webhook-description"
								value={description}
								onChange={(event) => setDescription(event.target.value)}
								maxLength={200}
							/>
						</div>
						<div className="space-y-2 sm:col-span-2">
							{supported?.includes("audit.redacted") && (
								<>
									<label className="flex items-center gap-2 text-sm">
										<input
											type="checkbox"
											checked={selectedEvents === "audit.redacted"}
											onChange={(event) =>
												setEvents(
													event.target.checked ? "audit.redacted" : undefined,
												)
											}
										/>
										Forward redacted audit events only
									</label>
									<p className="text-xs text-muted-foreground">
										Use a dedicated endpoint for all new events in this
										environment. Only the event reference, action, outcome and
										time are sent. This setting leaves existing subscriptions
										unchanged.
									</p>
								</>
							)}
							<Label htmlFor="webhook-events">Events (comma separated)</Label>
							<Input
								id="webhook-events"
								readOnly={selectedEvents === "audit.redacted"}
								value={selectedEvents}
								onChange={(event) => setEvents(event.target.value)}
								required
							/>
							<p className="text-xs text-muted-foreground">
								{supported
									? supported.length
										? `Available subscriptions include ${supported.join(", ")}.`
										: "Webhook subscriptions are unavailable for this project configuration."
									: "Supported groups: user.*, organization.*, session.*, mfa.*, passkey.*, sso.*, api-key.*, oauth2.*, admin.*, security.*"}
							</p>
						</div>
						<Button disabled={busy || supported?.length === 0}>
							Add endpoint
						</Button>
					</form>
					{secret && (
						<div className="rounded-md border p-4 space-y-3">
							<p className="text-sm">
								Save this signing secret in your webhook receiver. It is shown
								once.
							</p>
							<code className="text-xs break-all">{secret}</code>
							<div>
								<Button
									type="button"
									variant="outline"
									onClick={() => setSecret("")}
								>
									Hide secret
								</Button>
							</div>
						</div>
					)}
					{endpoints.isLoading && <p className="text-sm">Loading endpoints…</p>}
					{endpoints.error && (
						<p role="alert" className="text-sm text-destructive">
							{endpoints.error.message}
						</p>
					)}
					{endpoints.data?.endpoints.length === 0 && (
						<p className="text-sm text-muted-foreground">
							No endpoints configured.
						</p>
					)}
					{endpoints.data?.endpoints.map((endpoint) => (
						<div
							key={endpoint.id}
							className="flex flex-wrap justify-between items-start gap-4 border-b py-4"
						>
							<div className="min-w-0">
								<p className="font-medium text-sm break-all">{endpoint.url}</p>
								<p className="text-xs text-muted-foreground">
									{endpoint.description} · {endpoint.eventTypes.join(", ")}
								</p>
							</div>
							<div className="flex gap-2">
								<Button
									type="button"
									variant="outline"
									size="sm"
									disabled={busy}
									onClick={() => {
										if (
											window.confirm(
												"Rotate this signing secret? Update the receiver before subsequent deliveries.",
											)
										)
											void run(async () => {
												const result = await request<{ secret: string }>(
													"webhooks/rotate",
													{
														method: "POST",
														body: JSON.stringify({ id: endpoint.id }),
													},
												);
												setSecret(result.secret);
											});
									}}
								>
									Rotate secret
								</Button>
								<Button
									type="button"
									variant="outline"
									size="sm"
									disabled={busy}
									onClick={() => {
										if (
											window.confirm(
												"Delete this webhook endpoint and its delivery history?",
											)
										)
											void run(async () => {
												await request("webhooks/delete", {
													method: "POST",
													body: JSON.stringify({ id: endpoint.id }),
												});
											});
									}}
								>
									Delete
								</Button>
							</div>
						</div>
					))}
					{error && (
						<p role="alert" className="text-sm text-destructive">
							{error}
						</p>
					)}
				</CardContent>
			</Card>
			<Card>
				<CardHeader>
					<CardTitle>Delivery history</CardTitle>
					<CardDescription>
						Receivers should verify the signature and deduplicate by webhook-id.
					</CardDescription>
				</CardHeader>
				<CardContent className="space-y-4">
					{deliveries.isLoading && (
						<p className="text-sm">Loading deliveries…</p>
					)}
					{deliveries.error && (
						<p role="alert" className="text-sm text-destructive">
							{deliveries.error.message}
						</p>
					)}
					{deliveries.data?.deliveries.length === 0 && (
						<p className="text-sm text-muted-foreground">
							Events will appear after an endpoint is configured.
						</p>
					)}
					{deliveries.data?.deliveries.map((delivery) => (
						<div
							key={delivery.id}
							className="border-b py-3 text-sm flex flex-wrap justify-between gap-3"
						>
							<div>
								<p className="font-medium">
									{delivery.eventType} · {delivery.status}
								</p>
								<p className="text-xs text-muted-foreground">
									{new Date(delivery.createdAt).toLocaleString()} ·{" "}
									{delivery.attempts} attempts
									{delivery.statusCode ? ` · HTTP ${delivery.statusCode}` : ""}
								</p>
								{delivery.lastError && (
									<p className="text-xs text-destructive">
										{delivery.lastError}
									</p>
								)}
							</div>
							{delivery.status === "failed" &&
								delivery.attempts >= (endpoints.data?.maxAttempts ?? 8) && (
									<span className="text-xs text-muted-foreground">
										Attempt limit reached
									</span>
								)}
							{delivery.status === "failed" &&
								delivery.attempts < (endpoints.data?.maxAttempts ?? 8) && (
									<Button
										type="button"
										variant="outline"
										disabled={busy}
										onClick={() =>
											void run(async () => {
												await request("webhooks/retry", {
													method: "POST",
													body: JSON.stringify({ id: delivery.id }),
												});
											})
										}
									>
										Retry
									</Button>
								)}
						</div>
					))}
					<div className="flex justify-between">
						<Button
							type="button"
							variant="outline"
							disabled={offset === 0}
							onClick={() => setOffset(Math.max(0, offset - 25))}
						>
							Previous
						</Button>
						<Button
							type="button"
							variant="outline"
							disabled={
								!deliveries.data || offset + 25 >= deliveries.data.total
							}
							onClick={() => setOffset(offset + 25)}
						>
							Next
						</Button>
					</div>
				</CardContent>
			</Card>
		</div>
	);
}
