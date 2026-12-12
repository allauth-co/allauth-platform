"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { ClientDocument } from "@/lib/managed/oauth-documents";
import { oauthPreset, oauthPresets } from "@/lib/managed/oauth-presets";
import type {
	listDocuments,
	oauthConfiguration,
} from "@/lib/managed/oauth-storage";
import { managementRequest, StateMessage } from "./common";

type Configuration = {
	settings: ReturnType<typeof oauthConfiguration>;
	choices: string[];
	callbacks: string[];
	clients: Awaited<ReturnType<typeof listDocuments>>;
	review?: { document: ClientDocument; fingerprint: string };
};

/** Show the selected environment's provider and its separately approved OAuth clients. */
export function OAuthIntegrations({ project }: { project?: string }) {
	const path = project
		? "/api/admin/projects/" +
			encodeURIComponent(project) +
			"/oauth-integrations"
		: "/api/admin/platform/oauth-integrations";
	return <OAuthSettings key={path} path={path} />;
}

function OAuthSettings({ path }: { path: string }) {
	const client = useQueryClient();
	const key = ["oauth-integrations", path];
	const { data, error, isPending, refetch } = useQuery({
		queryKey: key,
		queryFn: ({ signal }) => managementRequest<Configuration>(path, { signal }),
	});
	const [saving, setSaving] = useState(false);
	const [review, setReview] = useState<Configuration["review"]>();
	async function update(change: { action: string } & Record<string, unknown>) {
		if (saving) return;
		setSaving(true);
		setReview(undefined);
		try {
			const { review, ...configuration } =
				await managementRequest<Configuration>(path, {
					method: "PATCH",
					body: JSON.stringify(change),
				});
			client.setQueryData(key, configuration);
			setReview(review);
			if (!review) {
				await client.invalidateQueries({ queryKey: ["admin", "applications"] });
				toast.success("OAuth settings saved");
			}
		} catch (failure) {
			toast.error(
				failure instanceof Error
					? failure.message
					: "Could not update OAuth settings.",
			);
		} finally {
			setSaving(false);
		}
	}
	function save(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const form = new FormData(event.currentTarget);
		const enabled = form.has("enabled");
		void update({
			action: "settings",
			settings: {
				version: data?.settings.version,
				popup: form.has("popup"),
				previews: form.getAll("preview"),
				enabled,
				...(enabled && {
					label: form.get("label"),
					issuer: form.get("issuer"),
					clientId: form.get("clientId"),
					secret: form.get("secret") || undefined,
				}),
			},
		});
	}
	if (!data || error) return <StateMessage loading={isPending} error={error} />;
	const { settings } = data;
	return (
		<>
			<section className="console-card">
				<div className="console-card-heading">
					<h2>OAuth sign-in</h2>
					<Button
						type="button"
						variant="outline"
						disabled={saving}
						onClick={() => {
							setReview(undefined);
							void refetch();
						}}
					>
						Refresh
					</Button>
				</div>
				<form
					key={settings.version}
					onSubmit={save}
					className="console-card-body space-y-4"
				>
					<label className="flex items-center gap-2">
						<input
							type="checkbox"
							name="popup"
							defaultChecked={settings.popup}
						/>
						Offer sign-in in a separate window
					</label>
					{data.choices.length > 0 && (
						<fieldset className="space-y-2">
							<legend className="font-medium">
								Development preview origins
							</legend>
							<p className="text-sm text-muted-foreground">
								Each selected app uses its own signed proxy callback. Register
								that exact URL with your provider.
							</p>
							{data.choices.map((origin) => (
								<label
									key={origin}
									className="flex items-center gap-2 break-all"
								>
									<input
										type="checkbox"
										name="preview"
										value={origin}
										defaultChecked={settings.previews.includes(origin)}
									/>
									{origin}
								</label>
							))}
						</fieldset>
					)}
					<fieldset className="space-y-3">
						<legend className="font-medium">OpenID Connect provider</legend>
						<p className="text-sm text-muted-foreground">
							Each environment supports one managed provider. Use a trusted
							issuer with same-origin discovery endpoints, PKCE and verified
							email. The issuer and client ID are fixed after activation.
						</p>
						<label className="flex items-center gap-2">
							<input
								type="checkbox"
								name="enabled"
								defaultChecked={settings.enabled}
							/>
							Enable provider
						</label>
						<ProviderFields settings={settings} />
						<p>Provider callbacks</p>
						{data.callbacks.map((url) => (
							<code className="block break-all text-xs" key={url}>
								{url}
							</code>
						))}
					</fieldset>
					<Button type="submit" disabled={saving}>
						Save OAuth settings
					</Button>
				</form>
			</section>
			<section className="console-card">
				<div className="console-card-heading">
					<h2>Client ID metadata documents</h2>
				</div>
				<div className="console-card-body space-y-4">
					<p className="text-sm text-muted-foreground">
						Review each public web client before approving it. AllAuth requires
						consent, PKCE and HTTPS callbacks on the document’s origin.
					</p>
					<form
						className="space-y-2"
						onSubmit={(event) => {
							event.preventDefault();
							void update({
								action: "inspect",
								url: new FormData(event.currentTarget).get("url"),
							});
						}}
					>
						<label>
							Document URL
							<Input
								name="url"
								type="url"
								maxLength={256}
								required
								placeholder="https://app.example.com/client.json"
								onChange={() => setReview(undefined)}
							/>
						</label>
						<Button type="submit" variant="outline" disabled={saving}>
							Review document
						</Button>
					</form>
					{review && (
						<article className="space-y-2 rounded-lg border p-4 break-all">
							<h3 className="font-medium">{review.document.client_name}</h3>
							<p>{review.document.client_id}</p>
							<p>Scopes · {review.document.scope}</p>
							{review.document.redirect_uris.map((uri) => (
								<code key={uri} className="block">
									{uri}
								</code>
							))}
							<Button
								type="button"
								disabled={saving}
								onClick={() =>
									void update({
										action: "approve",
										url: review.document.client_id,
										fingerprint: review.fingerprint,
										version:
											data.clients.find(
												(item) => item.clientId === review.document.client_id,
											)?.version ?? 0,
									})
								}
							>
								Approve client
							</Button>
						</article>
					)}
					{data.clients.map((item) => (
						<article
							key={item.clientId}
							className="space-y-1 border-t pt-3 break-all"
						>
							<h3 className="font-medium">
								{item.name} · {item.disabled ? "Disabled" : "Approved"}
							</h3>
							<p>{item.clientId}</p>
							<p>Scopes · {item.scopes.join(" ")}</p>
							{item.redirectUris.map((uri) => (
								<code key={uri} className="block">
									{uri}
								</code>
							))}
							<div className="flex flex-wrap gap-2">
								<Button
									type="button"
									variant="outline"
									disabled={saving}
									onClick={() =>
										void update({ action: "inspect", url: item.clientId })
									}
								>
									Review latest document
								</Button>
								{!item.disabled && (
									<Button
										type="button"
										variant="outline"
										disabled={saving}
										onClick={() => {
											if (
												window.confirm(
													"Disable this client and revoke its saved authorizations?",
												)
											)
												void update({
													action: "disable",
													url: item.clientId,
													version: item.version,
												});
										}}
									>
										Disable client
									</Button>
								)}
							</div>
						</article>
					))}
				</div>
			</section>
		</>
	);
}

/** Switching a new preset remounts all credential fields. Stored identities keep their issuer. */
export function ProviderFields({
	settings,
}: {
	settings: Configuration["settings"];
}) {
	const [selection, setSelection] = useState("");
	const preset = oauthPreset(settings.hasSecret ? settings.issuer : selection);
	return (
		<>
			{!settings.hasSecret && (
				<label className="block">
					Provider preset
					<select
						value={selection}
						onChange={(event) => setSelection(event.currentTarget.value)}
						className="block w-full rounded-md border bg-background px-3 py-2 text-sm"
					>
						<option value="">Custom OpenID Connect</option>
						{oauthPresets.map((item) => (
							<option key={item.issuer} value={item.issuer}>
								{item.label}
							</option>
						))}
					</select>
				</label>
			)}
			{preset && (
				<p className="text-sm text-muted-foreground">
					{preset.instructions} Register the exact callbacks below.{" "}
					<a className="underline" href={preset.docs} rel="noreferrer">
						{preset.label} setup guide
					</a>
				</p>
			)}
			<div key={selection} className="space-y-3">
				<label className="block">
					Button label
					<Input
						name="label"
						defaultValue={settings.label ?? preset?.label}
						maxLength={48}
						placeholder="Example"
					/>
				</label>
				<label className="block">
					Issuer URL
					<Input
						name="issuer"
						type="url"
						defaultValue={settings.issuer ?? preset?.issuer}
						readOnly={settings.hasSecret || !!preset}
						placeholder="https://login.example.com"
					/>
				</label>
				<label className="block">
					Client ID
					<Input
						name="clientId"
						defaultValue={settings.clientId}
						readOnly={settings.hasSecret}
						maxLength={256}
					/>
				</label>
				<label className="block">
					Client secret
					<Input
						name="secret"
						type="password"
						autoComplete="new-password"
						maxLength={2048}
						placeholder={
							settings.hasSecret
								? "Leave blank to keep the stored secret"
								: "Enter client secret"
						}
					/>
				</label>
			</div>
		</>
	);
}
