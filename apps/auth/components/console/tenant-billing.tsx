"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import type {
	Patch,
	Provider,
	PublicSettings,
	Secrets,
	Settings,
	SubscriptionPlan,
} from "@/lib/tenant-billing/settings";
import {
	meterProviders,
	providerLabels,
	providers,
	settingsPatch,
} from "@/lib/tenant-billing/settings";
import { managementRequest } from "./common";

const planLabel: Record<Provider, string> = {
	stripe: "Recurring price ID",
	polar: "Subscription product ID",
	creem: "Subscription product ID",
	chargebee: "Item price ID",
	commet: "Plan ID",
	autumn: "Plan ID",
};
const inputClass = "console-select w-full";
const fieldClass = "grid gap-2 text-sm";
const helpClass = "text-xs leading-relaxed text-muted-foreground";

/** Project settings stay separate from the platform workspace subscription. */
export function TenantBillingSettings({ project }: { project: string }) {
	return <ProjectSettings key={project} project={project} />;
}

function ProjectSettings({ project }: { project: string }) {
	const path =
		"/api/admin/projects/" + encodeURIComponent(project) + "/tenant-billing";
	const [model, setModel] = useState<PublicSettings>();
	const [version, reload] = useState(0);
	const [failure, setFailure] = useState(false);
	const [usageKey, showKey] = useState<string>();
	useEffect(() => {
		let active = true;
		void managementRequest<PublicSettings>(path)
			.then((value) => {
				if (active) {
					setModel(value);
					setFailure(false);
				}
			})
			.catch(() => {
				if (active) setFailure(true);
			});
		return () => {
			active = false;
		};
	}, [path, version]);
	return (
		<section
			className="console-card"
			aria-label="Customer billing and conversions"
		>
			<div className="console-card-heading">
				<div>
					<h2>Customer billing and conversions</h2>
					<p>
						Connect subscriptions for your app’s users and organisations. Your
						AllAuth workspace plan stays separate.
					</p>
				</div>
			</div>
			<div className="console-card-body space-y-4">
				{!model && !failure && (
					<p role="status">Loading integration settings…</p>
				)}
				{failure && <p role="alert">Could not load billing settings.</p>}
				{usageKey && (
					<div className="grid gap-2 rounded-md border p-4">
						<label className={fieldClass}>
							Backend key · shown once
							<input
								className={inputClass}
								readOnly
								value={usageKey}
								onFocus={(event) => event.target.select()}
							/>
						</label>
						<p className={helpClass}>
							Save this in your server’s secret manager. Never include it in
							browser code.
						</p>
						<Button
							variant="outline"
							type="button"
							onClick={() => showKey(undefined)}
						>
							Hide key
						</Button>
					</div>
				)}
				{model && (
					<SettingsForm
						key={model.version}
						model={model}
						path={path}
						saved={(result) => {
							const { usageKey: key, ...publicView } = result;
							setModel(publicView);
							showKey(key);
						}}
					/>
				)}
				<Button
					type="button"
					variant="outline"
					onClick={() => {
						setModel(undefined);
						setFailure(false);
						showKey(undefined);
						reload((v) => v + 1);
					}}
				>
					Reload saved settings
				</Button>
			</div>
		</section>
	);
}

type Result = PublicSettings & { usageKey?: string };
function SettingsForm({
	model,
	path,
	saved,
}: {
	model: PublicSettings;
	path: string;
	saved: (result: Result) => void;
}) {
	const [settings, set] = useState(model.settings);
	const [secrets, changeSecrets] = useState<Secrets>({});
	const [usageKey, changeKey] = useState<Patch["usageKey"]>("keep");
	const [confirmProduction, confirm] = useState(false);
	const [reporting, setReporting] = useState(!!model.revenueEnabledAt);
	const [features, changeFeatures] = useState(settings.features.join(", "));
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const { provider } = settings;
	const current =
		provider === model.settings.provider &&
		settings.site === model.settings.site;
	function changePlan(index: number, patch: Partial<SubscriptionPlan>) {
		set({
			...settings,
			plans: settings.plans.map((plan, i) =>
				index === i ? { ...plan, ...patch } : plan,
			),
		});
	}
	function credential(name: keyof Secrets, label: string) {
		const configured =
			(current || name === "dubToken") && model.configured[name];
		return (
			<label className={fieldClass}>
				{label}
				<input
					type="password"
					className={inputClass}
					autoComplete="new-password"
					value={secrets[name] ?? ""}
					placeholder={
						configured
							? "Saved · leave blank to keep"
							: "Enter " + label.toLowerCase()
					}
					onChange={(event) =>
						changeSecrets({
							...secrets,
							[name]: event.target.value || undefined,
						})
					}
				/>
			</label>
		);
	}
	async function submit() {
		const input = settingsPatch.safeParse({
			version: model.version,
			settings: {
				...settings,
				plans: settings.plans.map((plan) => ({
					...plan,
					entitlements: plan.entitlements
						?.map((value) => value.trim())
						.filter(Boolean),
				})),
				features: features
					.split(",")
					.map((v) => v.trim())
					.filter(Boolean),
			},
			secrets,
			usageKey,
			confirmProduction,
			revenueReporting: settings.enabled && provider === "stripe" && reporting,
		});
		if (!input.success) {
			setError(
				"Check the plan codes, provider IDs and features. Use distinct codes for included and metered features. Per-seat prices require organisation billing only. Included seats must fit within the plan ceiling.",
			);
			return;
		}
		if (
			new TextEncoder().encode(JSON.stringify(input.data)).byteLength > 16_384
		) {
			setError(
				"The settings exceed 16 KiB. Shorten the plan or feature lists before saving.",
			);
			return;
		}
		setBusy(true);
		setError("");
		try {
			saved(
				await managementRequest<Result>(path, {
					method: "PATCH",
					body: JSON.stringify(input.data),
				}),
			);
		} catch (reason) {
			setError(
				reason instanceof Error ? reason.message : "Could not save settings.",
			);
		} finally {
			setBusy(false);
		}
	}
	return (
		<form
			onSubmit={(event) => {
				event.preventDefault();
				void submit();
			}}
			className="space-y-4"
		>
			<p className={helpClass} role="status">
				{model.environment === "production" ? "Production" : "Development"} ·{" "}
				{model.version
					? "Saved revision " + model.version
					: "No saved settings"}{" "}
				· {model.pending} queued · {model.failed} failed
			</p>
			{model.lastReconciled && (
				<p className={helpClass}>
					Last subscription update{" "}
					{new Date(model.lastReconciled).toLocaleString()}
				</p>
			)}
			{!model.canManage && (
				<p className={helpClass}>
					Ask a workspace owner to change these settings.
				</p>
			)}
			<fieldset disabled={busy || !model.canManage} className="grid gap-4">
				<label className={fieldClass}>
					Billing provider
					<select
						className={inputClass}
						value={provider ?? ""}
						onChange={(event) => {
							const selected = event.target.value as Provider | "";
							set({
								...settings,
								provider: selected || null,
								enabled: false,
								site: "",
								plans: [],
								features: [],
							});
							changeSecrets({ dubToken: secrets.dubToken });
							changeFeatures("");
							setReporting(false);
							confirm(false);
						}}
					>
						<option value="">None</option>
						{providers.map((name) => (
							<option key={name} value={name}>
								{providerLabels[name]}
							</option>
						))}
					</select>
				</label>
				{provider && (
					<>
						<label className="flex gap-2 text-sm">
							<input
								type="checkbox"
								checked={settings.enabled}
								onChange={(event) =>
									set({ ...settings, enabled: event.target.checked })
								}
							/>
							Enable customer billing
						</label>
						<label className={fieldClass}>
							Billing accounts
							<select
								className={inputClass}
								value={settings.scope}
								onChange={(event) =>
									set({
										...settings,
										scope: event.target.value as Settings["scope"],
									})
								}
							>
								<option value="user">Individual users</option>
								<option value="organization">Organisations</option>
								<option value="both">Users and organisations</option>
							</select>
						</label>
						<p className={helpClass}>
							Only organisation owners can manage a shared subscription.
							Disabling billing pauses access and updates. Existing provider
							subscriptions continue.
						</p>
						{provider === "chargebee" && (
							<label className={fieldClass}>
								Chargebee site prefix
								<input
									className={inputClass}
									placeholder="your-site-test"
									value={settings.site}
									onChange={(event) => {
										set({ ...settings, site: event.target.value });
										changeSecrets({ dubToken: secrets.dubToken });
									}}
								/>
							</label>
						)}
						{credential("apiKey", providerLabels[provider] + " API key")}
						{provider !== "autumn" && (
							<>
								<label className={fieldClass}>
									Webhook URL
									<input
										className={inputClass}
										value={model.webhookUrl}
										readOnly
										onFocus={(event) => event.target.select()}
									/>
								</label>
								<p className={helpClass}>
									Subscribe to checkout and subscription changes. Provider
									events trigger a fresh subscription check.
								</p>
								{provider === "chargebee" &&
									credential("webhookUser", "Webhook basic auth username")}
								{credential(
									"webhookSecret",
									provider === "chargebee"
										? "Webhook basic auth password"
										: "Webhook signing secret",
								)}
							</>
						)}
						{provider === "stripe" && (
							<>
								<label className="flex gap-2 text-sm">
									<input
										type="checkbox"
										disabled={!settings.enabled}
										checked={settings.enabled && reporting}
										onChange={(event) => setReporting(event.target.checked)}
									/>
									Report Stripe receipts and refunds
								</label>
								<p className={helpClass}>
									Add invoice_payment.paid, refund.created, refund.updated and
									refund.failed to the same webhook. Allow read access to
									invoice payments, invoices, payment intents and refunds.
									Reports begin when enabled. Re-enabling reporting or replacing
									the API key starts a new reporting period.
								</p>
							</>
						)}
						{provider === "autumn" && (
							<p className={helpClass}>
								AllAuth refreshes subscriptions from Autumn on a schedule.
							</p>
						)}
						<h3 className="text-sm font-medium">Subscription plans</h3>
						<p className={helpClass}>
							Use a stable code such as pro-monthly in your app. Removing a
							mapping stops access for that plan.
						</p>
						{settings.plans.map((plan, index) => (
							<div
								className="grid gap-3 rounded-md border p-3 md:grid-cols-3"
								key={index}
							>
								{(["code", "label", "product"] as const).map((field) => (
									<label key={field} className={fieldClass}>
										{field === "code"
											? "App code"
											: field === "label"
												? "Display name"
												: planLabel[provider]}
										<input
											required
											value={plan[field]}
											className={inputClass}
											onChange={(event) =>
												changePlan(index, { [field]: event.target.value })
											}
										/>
									</label>
								))}
								<label className={fieldClass + " md:col-span-3"}>
									Included feature codes, separated by commas
									<input
										className={inputClass}
										placeholder="reports, custom-themes"
										value={plan.entitlements?.join(",") ?? ""}
										onChange={(event) =>
											changePlan(index, {
												entitlements: event.target.value
													? event.target.value.split(",")
													: undefined,
											})
										}
									/>
									<span className={helpClass}>
										Up to 32 features on this plan. Keep these separate from
										metered usage. Removing a feature ends that access
										immediately.
									</span>
								</label>
								{provider === "stripe" && (
									<>
										<label className={fieldClass}>
											First checkout trial days
											<input
												className={inputClass}
												type="number"
												min={1}
												max={90}
												step={1}
												placeholder="Off"
												value={plan.trialDays ?? ""}
												onChange={(event) =>
													changePlan(index, {
														trialDays: event.target.value
															? event.target.valueAsNumber
															: undefined,
													})
												}
											/>
											<span className={helpClass}>
												Leave blank to charge immediately. A trial lasts 1–90
												days and requires a payment method. An abandoned first
												checkout uses the offer.
											</span>
										</label>
										<div className="grid content-start gap-2 md:col-span-2">
											<label className="flex gap-2 text-sm">
												<input
													type="checkbox"
													checked={!!plan.perSeat}
													disabled={
														settings.scope !== "organization" && !plan.perSeat
													}
													onChange={(event) =>
														changePlan(index, {
															perSeat: event.target.checked ? true : undefined,
															includedSeats: undefined,
															maxSeats: undefined,
														})
													}
												/>
												{plan.includedSeats
													? "Seat billing with a base allowance"
													: "One paid seat per organisation member"}
											</label>
											<p className={helpClass}>
												Requires an organisation-only catalog and a licensed
												recurring Stripe price. Checkout counts current members.
												If membership exceeds purchased seats, access pauses
												until the owner updates the quantity in Stripe or
												membership falls.
											</p>
										</div>
										{model.environment === "development" &&
											settings.scope === "organization" &&
											plan.perSeat && (
												<fieldset className="grid gap-3 md:col-span-3 md:grid-cols-2">
													<legend className="mb-2 text-sm font-medium">
														Optional Stripe sandbox seat terms
													</legend>
													{(["includedSeats", "maxSeats"] as const).map(
														(field) => (
															<label key={field} className={fieldClass}>
																{field === "includedSeats"
																	? "Included seats"
																	: "Maximum seats"}
																<input
																	type="number"
																	step={1}
																	min={1}
																	max={1_000_000}
																	className={inputClass}
																	placeholder={
																		field === "includedSeats"
																			? "Per unit"
																			: "No plan ceiling"
																	}
																	value={plan[field] ?? ""}
																	onChange={(event) =>
																		changePlan(index, {
																			[field]: event.target.value
																				? event.target.valueAsNumber
																				: undefined,
																		})
																	}
																/>
															</label>
														),
													)}
													<p className={helpClass + " md:col-span-2"}>
														Included seats require a graduated price with a flat
														first tier and one extra rate above it. A ceiling
														pauses access above that member count. Saving
														changed terms requires a fresh Stripe check. Owners
														can preview a shortfall in their hosted organisation
														settings. AllAuth never increases an existing
														quantity automatically.
													</p>
												</fieldset>
											)}
									</>
								)}
								<Button
									type="button"
									variant="outline"
									onClick={() =>
										set({
											...settings,
											plans: settings.plans.filter((_, i) => i !== index),
										})
									}
								>
									Remove plan
								</Button>
							</div>
						))}
						<Button
							type="button"
							variant="outline"
							disabled={settings.plans.length >= 24}
							onClick={() =>
								set({
									...settings,
									plans: [
										...settings.plans,
										{ code: "", label: "", product: "" },
									],
								})
							}
						>
							Add plan
						</Button>
						{meterProviders.includes(provider) && (
							<label className={fieldClass}>
								Metered feature codes, separated by commas
								<input
									className={inputClass}
									value={features}
									onChange={(event) => changeFeatures(event.target.value)}
								/>
							</label>
						)}
						<label className={fieldClass}>
							Server access and usage endpoint
							<input
								className={inputClass}
								value={model.usageUrl}
								readOnly
								onFocus={(event) => event.target.select()}
							/>
						</label>
						<label className={fieldClass}>
							Backend key
							<select
								className={inputClass}
								value={usageKey}
								onChange={(event) =>
									changeKey(event.target.value as Patch["usageKey"])
								}
							>
								<option value="keep">
									{model.usageKeyConfigured && current
										? "Keep saved key"
										: "No key"}
								</option>
								<option value="rotate">
									{model.usageKeyConfigured
										? "Rotate key on save"
										: "Generate key on save"}
								</option>
								<option value="revoke">Revoke on save</option>
							</select>
						</label>
					</>
				)}
				<div className="grid gap-3 border-t pt-4">
					<label className="flex gap-2 text-sm">
						<input
							type="checkbox"
							checked={settings.dub.enabled}
							onChange={(event) =>
								set({
									...settings,
									dub: { ...settings.dub, enabled: event.target.checked },
								})
							}
						/>
						Enable Dub signup attribution
					</label>
					<p className={helpClass}>
						Call trackSignup after the user consents and verifies their email.
						AllAuth sends the Dub click ID, event name and an opaque customer
						ID. Disabling Dub clears the token and pending leads.
					</p>
					{settings.dub.enabled && (
						<>
							{credential("dubToken", "Dub API token")}
							<label className={fieldClass}>
								Dub lead event
								<input
									className={inputClass}
									required
									value={settings.dub.event}
									onChange={(event) =>
										set({
											...settings,
											dub: { ...settings.dub, event: event.target.value },
										})
									}
								/>
							</label>
						</>
					)}
				</div>
				{!current && model.settings.provider && (
					<p role="alert">
						Changing providers or sites clears the previous billing credentials
						and backend key.
					</p>
				)}
				{model.environment === "production" &&
					(settings.enabled || settings.dub.enabled) && (
						<label className="flex gap-2 text-sm">
							<input
								type="checkbox"
								required
								checked={confirmProduction}
								onChange={(event) => confirm(event.target.checked)}
							/>
							I have checked the live credentials and plan IDs for production.
						</label>
					)}
				{error && (
					<p role="alert" className="text-sm text-destructive">
						{error}
					</p>
				)}
				{model.canManage && (
					<Button type="submit" className="console-primary">
						{busy ? "Saving…" : "Save integrations"}
					</Button>
				)}
			</fieldset>
		</form>
	);
}
