"use client";

import { useQuery } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { managementRequest, StateMessage } from "./common";

type Machine = {
	id: string;
	name: string;
	expiresAt: string;
	version: number;
	organizationScopes: string[];
};
type MachineState = {
	signer?: { issuer: string; kid: string | null } | null;
	enabled: boolean;
	machines: Machine[];
	grants: { machineId: string; audience: string; scopes: string[] }[];
	limits: {
		perProject: number;
		tokensPerMachine: number;
		perOrganization: number;
	};
};
const input = "w-full rounded-md border bg-transparent p-2 text-sm";
function scopes(raw: FormDataEntryValue | null) {
	return String(raw ?? "")
		.split(",")
		.map((scope) => scope.trim())
		.filter(Boolean);
}

/** Render one project at a time. Never put a machine secret into the shared query cache. */
export function Machines({ project }: { project: string }) {
	const path =
		"/api/admin/projects/" + encodeURIComponent(project) + "/machines";
	const { data, isPending, error, refetch } = useQuery({
		queryKey: ["machine-identities", project],
		queryFn: () => managementRequest<MachineState>(path),
	});
	const [busy, setBusy] = useState(false);
	const [key, setKey] = useState("");
	async function change(body: object, confirmation?: string) {
		if (busy || (confirmation && !window.confirm(confirmation))) return false;
		setBusy(true);
		setKey("");
		try {
			const result = await managementRequest<{ key?: string }>(path, {
				method: "POST",
				body: JSON.stringify(body),
			});
			if (result.key) setKey(result.key);
			await refetch();
			toast.success("Machine settings updated");
			return true;
		} catch (reason) {
			toast.error(
				reason instanceof Error
					? reason.message
					: "Machine settings could not be updated",
			);
			await refetch();
			return false;
		} finally {
			setBusy(false);
		}
	}
	async function submit(
		event: FormEvent<HTMLFormElement>,
		action: "create" | "grant",
	) {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		const source = values.get("machineId"),
			audience = values.get("audience");
		if (action === "grant" && source === audience) {
			toast.error("Choose a different receiving machine.");
			return;
		}
		const grant = data?.grants.find(
			(row) => row.machineId === source && row.audience === audience,
		);
		const body =
			action === "create"
				? {
						action,
						name: values.get("name"),
						organizationScopes: scopes(values.get("scopes")),
						expiresInDays: Number(values.get("expiresInDays")),
					}
				: {
						action,
						machineId: source,
						audience,
						scopes: scopes(values.get("scopes")),
					};
		if (
			await change(
				body,
				grant
					? "Replacing this grant stops online verification. Offline tokens can work until expiry. Continue?"
					: undefined,
			)
		)
			form.reset();
	}
	const name = (id: string) =>
		data?.machines.find((item) => item.id === id)?.name ?? id;
	return (
		<section className="console-card">
			<div className="console-card-heading">
				<h2>Machine identities</h2>
			</div>
			<div className="console-card-body space-y-5">
				<StateMessage loading={isPending} error={error} />
				{data && (
					<>
						<div className="flex flex-wrap items-center justify-between gap-3">
							<p className="max-w-xl text-sm">
								Connect backend services with short-lived tokens scoped to a
								receiving machine in {project}.
							</p>
							<Button
								type="button"
								variant={data.enabled ? "outline" : "default"}
								disabled={busy}
								onClick={() =>
									void (data.enabled
										? change(
												{ action: "disable", confirm: true },
												"Disable machine identities and permanently revoke all machine keys, organization keys, grants and tokens for " +
													project +
													"?",
											)
										: change({ action: "enable" }))
								}
							>
								{data.enabled
									? "Disable and revoke all"
									: "Enable machine identities"}
							</Button>
						</div>
						{data.enabled && (
							<>
								<p className="text-sm text-muted-foreground">
									{data.machines.length} of {data.limits.perProject} machines ·{" "}
									{data.limits.tokensPerMachine} live tokens per machine ·{" "}
									{data.limits.perOrganization} keys per organization
								</p>
								{data.signer && (
									<details className="space-y-3 rounded-md border p-4 text-sm">
										<summary className="cursor-pointer font-medium">
											Signed machine tokens ·{" "}
											{data.signer.kid ? "Enabled" : "Off"}
										</summary>
										<p>
											Allow services to verify JWTs locally for up to 60
											seconds. Offline verifiers can accept revoked tokens until
											expiry. Keep using opaque tokens for immediate revocation.
										</p>
										<dl className="space-y-2 break-all">
											<dt className="font-medium">Issuer</dt>
											<dd>
												<code>{data.signer.issuer}</code>
											</dd>
											<dt className="font-medium">Public key set</dt>
											<dd>
												<code>{data.signer.issuer}/jwks</code>
											</dd>
											{data.signer.kid && (
												<>
													<dt className="font-medium">Key ID</dt>
													<dd>
														<code>{data.signer.kid}</code>
													</dd>
												</>
											)}
										</dl>
										<div className="flex flex-wrap gap-2">
											<Button
												type="button"
												variant="outline"
												disabled={busy || !!key}
												onClick={() =>
													void change(
														{
															action: "signingKey",
															kid: data.signer?.kid,
															enabled: true,
															confirm: true,
														},
														data.signer?.kid
															? "Rotate the signing key and retire the previous public key now?"
															: "Allow registered machines to request signed tokens for their existing grants?",
													)
												}
											>
												{data.signer.kid
													? "Rotate signing key"
													: "Enable signed tokens"}
											</Button>
											{data.signer.kid && (
												<Button
													type="button"
													variant="outline"
													disabled={busy || !!key}
													onClick={() =>
														void change(
															{
																action: "signingKey",
																kid: data.signer?.kid,
																enabled: false,
																confirm: true,
															},
															"Stop signing machine tokens and retire the public key?",
														)
													}
												>
													Disable signing
												</Button>
											)}
										</div>
									</details>
								)}
								{key && (
									<div
										className="space-y-2 rounded-md border p-4"
										role="status"
									>
										<label className="grid gap-2 text-sm font-medium">
											Save this key now. You can only see it once.
											<input
												className={input + " font-mono"}
												readOnly
												value={key}
												autoComplete="off"
												onFocus={(event) => event.currentTarget.select()}
											/>
										</label>
										<Button
											type="button"
											variant="outline"
											onClick={() => setKey("")}
										>
											I’ve saved the key
										</Button>
									</div>
								)}
								<form
									className="grid gap-3 md:grid-cols-2"
									onSubmit={(event) => void submit(event, "create")}
								>
									<label className="grid gap-1 text-sm">
										Machine name
										<input
											required
											className={input}
											name="name"
											maxLength={80}
											placeholder="Invoice worker"
										/>
									</label>
									<label className="grid gap-1 text-sm">
										Key lifetime in days
										<input
											required
											type="number"
											min={1}
											max={90}
											defaultValue={90}
											name="expiresInDays"
											className={input}
										/>
									</label>
									<label className="grid gap-1 text-sm md:col-span-2">
										Organization key scopes (optional)
										<input
											name="scopes"
											className={input}
											placeholder="invoices:read, invoices:write"
										/>
										<span className="text-muted-foreground">
											Organization owners can issue keys for these permissions
											on this receiving machine. Leave blank to disable
											organization keys.
										</span>
									</label>
									<div>
										<Button
											disabled={
												busy ||
												!!key ||
												data.machines.length >= data.limits.perProject
											}
										>
											Create machine
										</Button>
									</div>
								</form>
								{data.machines.map((machine) => (
									<div
										className="flex flex-wrap items-center justify-between gap-3 border-t pt-3"
										key={machine.id}
									>
										<div className="min-w-0 text-sm">
											<strong>{machine.name}</strong>
											<p className="break-all font-mono text-xs">
												{machine.id}
											</p>
											<p className="text-muted-foreground">
												Key {machine.version} expires{" "}
												{machine.expiresAt.slice(0, 10)} UTC
											</p>
											{!!machine.organizationScopes.length && (
												<p className="break-all">
													Organization scopes ·{" "}
													{machine.organizationScopes.join(", ")}
												</p>
											)}
										</div>
										<div className="flex flex-wrap gap-2">
											<Button
												variant="outline"
												disabled={busy || !!key}
												type="button"
												onClick={() =>
													void change(
														{
															action: "rotate",
															id: machine.id,
															version: machine.version,
														},
														"Replace the key for " +
															machine.name +
															" with a 90-day key and stop online token verification? Offline tokens can work until expiry.",
													)
												}
											>
												Rotate key
											</Button>
											<Button
												variant="outline"
												disabled={busy || !!key}
												type="button"
												onClick={() =>
													void change(
														{ action: "revoke", id: machine.id },
														"Revoke " +
															machine.name +
															" and remove all its keys, grants and tokens?",
													)
												}
											>
												Revoke
											</Button>
										</div>
									</div>
								))}
								{data.machines.length > 1 && (
									<form
										className="grid gap-3 border-t pt-4 md:grid-cols-2"
										onSubmit={(event) => void submit(event, "grant")}
									>
										<h3 className="font-medium md:col-span-2">
											Grant machine access
										</h3>
										{(["machineId", "audience"] as const).map((field) => (
											<label key={field} className="grid gap-1 text-sm">
												{field === "machineId"
													? "Calling machine"
													: "Receiving machine"}
												<select
													className={input}
													required
													name={field}
													defaultValue=""
												>
													<option value="" disabled>
														Choose a machine
													</option>
													{data.machines.map((machine) => (
														<option key={machine.id} value={machine.id}>
															{machine.name}
														</option>
													))}
												</select>
											</label>
										))}
										<label className="grid gap-1 text-sm md:col-span-2">
											Allowed scopes, separated by commas
											<input
												name="scopes"
												className={input}
												required
												placeholder="invoices:read, invoices:write"
											/>
										</label>
										<div>
											<Button disabled={busy || !!key}>Save grant</Button>
										</div>
									</form>
								)}
								{data.grants.map((grant) => (
									<div
										key={grant.machineId + grant.audience}
										className="flex flex-wrap items-center justify-between gap-2 text-sm"
									>
										<p className="break-all">
											{name(grant.machineId)} to {name(grant.audience)} ·{" "}
											{grant.scopes.join(", ")}
										</p>
										<Button
											variant="outline"
											type="button"
											disabled={busy || !!key}
											onClick={() =>
												void change(
													{
														action: "withdraw",
														machineId: grant.machineId,
														audience: grant.audience,
													},
													"Revoke this grant and all tokens issued under it?",
												)
											}
										>
											Withdraw grant
										</Button>
									</div>
								))}
							</>
						)}
					</>
				)}
			</div>
		</section>
	);
}
