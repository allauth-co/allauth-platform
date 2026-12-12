"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import type {
	JwtTemplate,
	TemplateSettings,
} from "@/lib/jwt-templates/settings";
import {
	previewClaims,
	templateClaimNames,
	templateList,
} from "@/lib/jwt-templates/settings";
import { managementRequest } from "./common";

const help = "text-sm text-muted-foreground";
const label = "grid gap-1 text-sm";
const inputStyle = "console-select w-full";
const claims = {
	email: "Verified email and verification status",
	name: "Name",
	username: "Username when available",
	organization_id: "Active organisation ID (requires membership)",
};

/** Present the selected environment's issuer, public keys and short-lived template controls. */
export function JwtTemplates({ project }: { project: string }) {
	return <ProjectTemplates project={project} key={project} />;
}

function ProjectTemplates({ project }: { project: string }) {
	const path =
		"/api/admin/projects/" + encodeURIComponent(project) + "/jwt-templates";
	const [model, setModel] = useState<TemplateSettings>();
	const [failed, setFailed] = useState(false);
	const [saved, setSaved] = useState(false);
	useEffect(() => {
		let active = true;
		void managementRequest<TemplateSettings>(path)
			.then((value) => {
				if (active) setModel(value);
			})
			.catch(() => {
				if (active) setFailed(true);
			});
		return () => {
			active = false;
		};
	}, [path]);
	return (
		<section className="console-card" aria-label="JWT templates">
			<div className="console-card-heading">
				<div>
					<h2>JWT templates</h2>
					<p>
						Issue short-lived tokens to verified users for a registered HTTPS
						service.
					</p>
				</div>
			</div>
			<div className="console-card-body space-y-4">
				{!failed && !model && <p role="status">Loading JWT templates…</p>}
				{failed && <p role="alert">Could not load JWT templates.</p>}
				{saved && <p role="status">JWT templates saved.</p>}
				{model && (
					<Editor
						key={model.version}
						model={model}
						onEdit={() => setSaved(false)}
						save={async (change) => {
							const result = await managementRequest<TemplateSettings>(path, {
								method: "PATCH",
								body: JSON.stringify(change),
							});
							setModel(result);
							setSaved(true);
						}}
					/>
				)}
			</div>
		</section>
	);
}

function Editor({
	model,
	onEdit,
	save,
}: {
	model: TemplateSettings;
	onEdit: () => void;
	save: (change: unknown) => Promise<void>;
}) {
	const next = useRef(model.templates.length);
	const [rows, setRows] = useState(() =>
		model.templates.map((template, id) => ({ template, id })),
	);
	const [rotate, setRotate] = useState(false);
	const [confirmed, setConfirmed] = useState(false);
	const [busy, setBusy] = useState(false);
	const [failure, setFailure] = useState("");
	const production = model.environment === "production";
	const templates = rows.map(({ template }) => template);
	const valid =
		templateList.safeParse(templates).success &&
		templates.every((item) => model.audiences.includes(item.audience));
	const changed =
		rotate || JSON.stringify(templates) !== JSON.stringify(model.templates);
	function edit() {
		onEdit();
		setFailure("");
		setConfirmed(false);
	}
	return (
		<form
			className="grid min-w-0 gap-4"
			onSubmit={async (event) => {
				event.preventDefault();
				if (
					!model.canManage ||
					!valid ||
					busy ||
					!changed ||
					(production && !confirmed)
				)
					return;
				edit();
				setBusy(true);
				try {
					await save({
						version: model.version,
						templates,
						rotate,
						confirmProduction: confirmed,
					});
				} catch (error) {
					setFailure(
						error instanceof Error
							? error.message
							: "Could not save JWT templates.",
					);
					setBusy(false);
				}
			}}
		>
			<label className={label}>
				Issuer
				<input className={inputStyle} value={model.issuer} readOnly />
			</label>
			<label className={label}>
				Public key set (JWKS)
				<input className={inputStyle} value={model.jwksUrl} readOnly />
			</label>
			{!model.canManage && (
				<p className={help}>
					Only a workspace owner or platform administrator can change templates.
				</p>
			)}
			{!model.audiences.length && (
				<p className={help}>
					Register an HTTPS app origin in this environment before adding a
					template.
				</p>
			)}
			{!rows.length && (
				<p className={help}>
					{changed
						? "Save to remove all templates and stop new token requests."
						: "No templates configured. Token issuance is off."}
				</p>
			)}
			{rows.map(({ template, id }) => {
				const update = (patch: Partial<JwtTemplate>) => {
					edit();
					setRows(
						rows.map((row) =>
							row.id === id ? { id, template: { ...template, ...patch } } : row,
						),
					);
				};
				const sample = previewClaims(template, model);
				return (
					<fieldset
						key={id}
						disabled={!model.canManage || busy}
						className="grid min-w-0 gap-3 rounded-lg border p-4"
					>
						<legend className="px-1 font-medium">
							{template.name || "New template"}
						</legend>
						<label className={label}>
							Template name
							<input
								className={inputStyle}
								required
								maxLength={48}
								placeholder="reports"
								value={template.name}
								onChange={(event) => update({ name: event.target.value })}
							/>
						</label>
						<label className={label}>
							Audience
							<select
								className={inputStyle}
								value={template.audience}
								onChange={(event) => update({ audience: event.target.value })}
							>
								{!model.audiences.includes(template.audience) && (
									<option disabled value={template.audience}>
										Choose a registered audience
									</option>
								)}
								{model.audiences.map((origin) => (
									<option key={origin} value={origin}>
										{origin}
									</option>
								))}
							</select>
						</label>
						<label className={label}>
							Lifetime in seconds (30–300)
							<input
								className={inputStyle}
								type="number"
								min={30}
								max={300}
								step={1}
								required
								value={template.ttlSeconds || ""}
								onChange={(event) =>
									update({ ttlSeconds: Number(event.target.value) })
								}
							/>
						</label>
						<p className={help}>
							Every verified user of this project can request enabled templates.
							Select only the information this service needs. Copy a selected
							value to one unique field starting with custom_ followed by a
							lowercase letter and up to 39 more lowercase letters, digits or
							underscores.
						</p>
						{templateClaimNames.map((key) => (
							<div key={key} className="space-y-2">
								<label className="flex items-center gap-2 text-sm">
									<input
										type="checkbox"
										checked={template.claims.includes(key)}
										onChange={(event) =>
											update({
												aliases: event.target.checked
													? template.aliases
													: { ...template.aliases, [key]: undefined },
												claims: event.target.checked
													? [...template.claims, key]
													: template.claims.filter((claim) => claim !== key),
											})
										}
									/>
									{claims[key]}
								</label>
								{template.claims.includes(key) && (
									<label className={label}>
										Optional copy of {key}
										<input
											className={inputStyle}
											placeholder="custom_field"
											maxLength={47}
											pattern="custom_[a-z][a-z0-9_]{0,39}"
											value={template.aliases?.[key] ?? ""}
											onChange={(event) =>
												update({
													aliases: {
														...template.aliases,
														[key]: event.target.value || undefined,
													},
												})
											}
										/>
									</label>
								)}
							</div>
						))}
						{sample && (
							<details>
								<summary className="cursor-pointer text-sm">
									Unsigned preview with sample data
								</summary>
								<pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-muted p-3 text-xs">
									{JSON.stringify(sample, null, 2)}
								</pre>
							</details>
						)}
						<div className="flex flex-wrap items-center justify-between gap-2">
							<label className="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									checked={template.enabled}
									onChange={(event) =>
										update({ enabled: event.target.checked })
									}
								/>
								Enable issuance
							</label>
							{model.canManage && (
								<Button
									variant="outline"
									type="button"
									onClick={() => {
										edit();
										setRows(rows.filter((row) => row.id !== id));
									}}
								>
									Remove template
								</Button>
							)}
						</div>
					</fieldset>
				);
			})}
			{model.canManage && rows.length < 8 && !!model.audiences.length && (
				<Button
					variant="outline"
					type="button"
					disabled={busy}
					onClick={() => {
						edit();
						setRows([
							...rows,
							{
								id: next.current++,
								template: {
									name: "",
									enabled: false,
									audience: model.audiences[0],
									ttlSeconds: 120,
									claims: [],
								},
							},
						]);
					}}
				>
					Add template
				</Button>
			)}
			{!valid && (
				<p role="alert">
					Choose a registered audience, 30–300 seconds and a unique name up to
					48 characters. Start with a lowercase letter and use lowercase
					letters, digits, dashes or underscores.
				</p>
			)}
			{model.kid && (
				<div className="grid gap-2">
					<p className={help + " break-all"}>Signing key · {model.kid}</p>
					{model.previousUntil ? (
						<p className={help}>
							The previous public key remains available until{" "}
							{model.previousUntil}. Reload after this time to rotate again.
						</p>
					) : (
						model.canManage && (
							<label className="flex items-center gap-2 text-sm">
								<input
									type="checkbox"
									disabled={busy}
									checked={rotate}
									onChange={(event) => {
										edit();
										setRotate(event.target.checked);
									}}
								/>
								Rotate the signing key for all templates and publish both keys
								for six minutes
							</label>
						)
					)}
				</div>
			)}
			{model.canManage && changed && (
				<>
					<p className={help}>
						Existing tokens can remain valid for up to five minutes after
						changes.
					</p>
					{production && (
						<label className="flex items-center gap-2 text-sm">
							<input
								type="checkbox"
								disabled={busy}
								checked={confirmed}
								onChange={(event) => setConfirmed(event.target.checked)}
							/>
							I confirm these production changes
						</label>
					)}
					<Button
						type="submit"
						disabled={busy || !valid || (production && !confirmed)}
					>
						{busy ? "Saving…" : "Save JWT templates"}
					</Button>
				</>
			)}
			{failure && <p role="alert">{failure}</p>}
		</form>
	);
}
