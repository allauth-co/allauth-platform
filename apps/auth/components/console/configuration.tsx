"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, KeyRound, Mail, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { AppSelect, AppSelectOption } from "@/components/ui/app-select";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import type { ConfigurationProviders } from "@/lib/auth-policy/api";
import { passwordPolicySchema } from "@/lib/auth-policy/password";
import type { AccountSecurity, AuthPolicy } from "@/lib/auth-policy/policy";
import {
	accountSecuritySchema,
	supportCallbackSchema,
} from "@/lib/auth-policy/policy";
import { registrationPolicySchema } from "@/lib/auth-policy/registration";
import { projectManagementPath } from "@/lib/management-client";
import {
	Badge,
	DateText,
	managementRequest,
	PageHeading,
	StateMessage,
} from "./common";
import { GoogleProviderSettingsConsole } from "./google-provider-settings";
import { RegistrationSettings } from "./registration";

interface Configuration {
	scope: {
		type: "platform" | "project";
		id: string;
		name: string;
		slug?: string;
	};
	version: number;
	policy: AuthPolicy;
	providers: ConfigurationProviders;
	updatedAt: string | null;
	capabilities: {
		passkeys: boolean;
		twoFactor: boolean;
		organizations: boolean;
		enterpriseSSO: boolean;
		sms: boolean;
		countryLookup?: boolean;
		requiredMFA: boolean;
		requiredMFANeedsEnrollment: boolean;
		sessionExpiryAppliesTo: string;
		providerConfiguration: string;
	};
}
export function ConsoleConfiguration({
	project,
	section = "authentication",
}: {
	project?: string;
	section?: "authentication" | "organizations";
}) {
	return (
		<ScopedConfiguration
			key={`${project || "platform"}:${section}`}
			project={project}
			section={section}
		/>
	);
}

function ScopedConfiguration({
	project,
	section,
}: {
	project?: string;
	section: "authentication" | "organizations";
}) {
	const active = useRef(true);
	useEffect(() => {
		active.current = true;
		return () => {
			active.current = false;
		};
	}, []);
	const [tab, setTab] = useState("Email & password");
	const [draft, setDraft] = useState<AuthPolicy>();
	const [busy, setBusy] = useState(false);
	const cache = useQueryClient();
	const key = ["console-configuration", project ?? null];
	const path = projectManagementPath("/api/admin/configuration", project);
	const query = useQuery({
		queryKey: key,
		queryFn: ({ signal }) => managementRequest<Configuration>(path, { signal }),
	});
	const data = query.data;
	const policy = draft || data?.policy;
	const dirty =
		!!data && !!draft && JSON.stringify(draft) !== JSON.stringify(data.policy);
	const invalidPasswordPolicy =
		!!policy && !passwordPolicySchema.safeParse(policy.passwordPolicy).success;
	const invalidRegistration =
		!!policy?.registration &&
		(!policy.requireEmailVerification ||
			!registrationPolicySchema.safeParse(policy.registration).success);
	const invalidSupportCallback =
		!!policy?.supportAccess &&
		!supportCallbackSchema.safeParse(policy.supportAccess.callbackUrl).success;
	const phone = policy?.phoneAuthentication ?? {
		phoneSignUp: false,
		smsSecondFactor: false,
	};
	const phoneAvailable = !!(
		policy?.requireEmailVerification &&
		data?.providers.email &&
		data.capabilities.sms
	);
	const invalidAccountSecurity =
		((phone.smsSecondFactor || phone.phoneSignUp) && !phoneAvailable) ||
		(phone.phoneSignUp &&
			(!policy?.signUpEnabled || policy.mfaMode === "required")) ||
		(Boolean(
			policy?.sessionTasks?.requireMfaEnrollment ||
				policy?.sessionTasks?.selectOrganization,
		) &&
			!policy?.requireEmailVerification) ||
		(!!policy?.accountSecurity &&
			(!accountSecuritySchema.safeParse(policy.accountSecurity).success ||
				(policy.accountSecurity.profileEmails &&
					(!policy.requireEmailVerification || !data?.providers.email)) ||
				(policy.accountSecurity.verifyNewDevices &&
					(!policy.requireEmailVerification ||
						(!data?.providers.email && policy.mfaMode !== "required")))));
	const cannotSave =
		busy ||
		invalidRegistration ||
		invalidPasswordPolicy ||
		invalidSupportCallback ||
		invalidAccountSecurity;
	const change = <K extends keyof AuthPolicy>(key: K, value: AuthPolicy[K]) => {
		if (policy) setDraft({ ...policy, [key]: value });
	};
	const save = async () => {
		if (!data || !policy || cannotSave) return;
		setBusy(true);
		try {
			await managementRequest<Configuration>(path, {
				method: "PATCH",
				body: JSON.stringify({
					version: data.version,
					policy,
					...(data.policy.registration && !policy.registration
						? { clearRegistration: true }
						: {}),
				}),
			});
			if (active.current) {
				toast.success("Settings saved");
				setDraft(undefined);
			}
			await cache.invalidateQueries({ queryKey: key });
		} catch (error) {
			if (active.current)
				toast.error(
					error instanceof Error
						? error.message
						: "Settings could not be saved.",
				);
		} finally {
			if (active.current) setBusy(false);
		}
	};
	return (
		<>
			<PageHeading
				title={
					section === "organizations"
						? "Organization settings"
						: "User & authentication"
				}
				description={
					section === "organizations"
						? "Choose who can create organizations in this application environment."
						: "Configure how people create accounts, sign in and protect their identity."
				}
			>
				{dirty && (
					<Button
						type="button"
						variant="ghost"
						disabled={busy}
						onClick={() => setDraft(undefined)}
					>
						Discard
					</Button>
				)}
				<Button
					type="button"
					className="console-primary"
					disabled={!dirty || cannotSave}
					onClick={() => void save()}
				>
					{busy ? "Saving…" : "Save changes"}
				</Button>
			</PageHeading>
			<StateMessage loading={query.isPending} error={query.error} />
			{data && policy && (
				<>
					<div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground mb-7">
						<Badge tone="blue">{data.scope.name}</Badge>
						<span>Changes apply to this environment.</span>
						{data.updatedAt && (
							<span>
								Updated <DateText value={data.updatedAt} time />
							</span>
						)}
					</div>
					{section === "authentication" ? (
						<>
							<div className="console-subtabs overflow-auto">
								{[
									"Email & password",
									...(project ? ["Registration"] : []),
									"Social connections",
									"Passkeys",
									"Multi-factor",
									"Sessions",
									...(project ? ["Account security", "Support access"] : []),
								].map((value) => (
									<button
										type="button"
										data-active={tab === value}
										key={value}
										onClick={() => setTab(value)}
									>
										{value}
									</button>
								))}
							</div>
							{tab === "Registration" && project && (
								<RegistrationSettings
									project={project}
									emailAvailable={data.providers.email}
									value={policy.registration}
									countryLookup={data.capabilities.countryLookup}
									busy={busy}
									dirty={dirty}
									invalid={invalidRegistration}
									verified={policy.requireEmailVerification}
									enabled={policy.signUpEnabled}
									onChange={(value) => change("registration", value)}
								/>
							)}
							{tab === "Email & password" && (
								<>
									<div className="console-card mb-6">
										<div className="console-card-heading">
											<div>
												<h2>Email & password</h2>
												<p>
													Allow users to sign in with an email address and
													password.
												</p>
											</div>
											<Mail size={17} className="text-muted-foreground" />
										</div>
										<Setting
											title="Email and password sign-in"
											description="Enable password authentication for existing and new accounts."
											checked={policy.emailAndPasswordEnabled}
											onChange={(value) =>
												change("emailAndPasswordEnabled", value)
											}
											disabled={busy}
										/>
										<Setting
											title="Allow new sign-ups"
											description="Let people create an account. Turning this off keeps existing accounts active."
											checked={policy.signUpEnabled}
											onChange={(value) => change("signUpEnabled", value)}
											disabled={busy}
										/>
										<Setting
											title="Require email verification"
											description="Verify ownership of the email address before the account can sign in."
											checked={policy.requireEmailVerification}
											onChange={(value) =>
												change("requireEmailVerification", value)
											}
											disabled={busy}
										/>
										{project && (
											<Setting
												title="Additional verified email addresses"
												description="Let people verify up to four secondary addresses in their profile. Only the primary address receives sign-in and recovery messages. Requires email delivery and verification."
												checked={!!policy.accountSecurity?.profileEmails}
												onChange={(profileEmails) =>
													change("accountSecurity", {
														...policy.accountSecurity,
														profileEmails,
													})
												}
												disabled={
													busy ||
													(!policy.accountSecurity?.profileEmails &&
														(!data.providers.email ||
															!policy.requireEmailVerification))
												}
											/>
										)}
									</div>
									<div className="console-card mb-6">
										<div className="console-card-heading">
											<div>
												<h2>Password rules</h2>
												<p>
													Choose requirements for new and changed passwords in
													this application environment. Existing passwords can
													still sign in.
												</p>
											</div>
											<KeyRound size={17} className="text-muted-foreground" />
										</div>
										{(
											[
												["minLength", "Minimum password length", 6],
												["maxLength", "Maximum password length", 8],
											] as const
										).map(([field, label, minimum]) => (
											<div className="console-setting-row" key={field}>
												<label htmlFor={`password-${field}`}>
													<strong>{label}</strong>
													<p>
														{field === "minLength"
															? "Default: 8 characters. Choose between 6 and 128."
															: "Accept up to 128 characters."}
													</p>
												</label>
												<input
													id={`password-${field}`}
													type="number"
													min={minimum}
													max={128}
													step={1}
													value={
														Number.isNaN(policy.passwordPolicy[field])
															? ""
															: policy.passwordPolicy[field]
													}
													disabled={busy}
													className="h-9 w-24 rounded-md border bg-background px-3 text-sm"
													onChange={(event) =>
														change("passwordPolicy", {
															...policy.passwordPolicy,
															[field]: event.target.valueAsNumber,
														})
													}
												/>
											</div>
										))}
										{invalidPasswordPolicy && (
											<p
												role="alert"
												className="console-card-body text-sm text-destructive"
											>
												Use whole numbers: minimum 6–128, maximum 8–128, with
												maximum at least the minimum.
											</p>
										)}
										{(
											[
												[
													"requireUppercase",
													"Require an uppercase letter",
													"Include at least one uppercase letter.",
												],
												[
													"requireLowercase",
													"Require a lowercase letter",
													"Include at least one lowercase letter.",
												],
												[
													"requireNumber",
													"Require a number",
													"Include at least one number.",
												],
												[
													"requireSymbol",
													"Require a symbol",
													"Include at least one symbol.",
												],
											] as const
										).map(([field, title, description]) => (
											<Setting
												key={field}
												title={title}
												description={description}
												checked={policy.passwordPolicy[field]}
												onChange={(value) =>
													change("passwordPolicy", {
														...policy.passwordPolicy,
														[field]: value,
													})
												}
												disabled={busy}
											/>
										))}
									</div>
									<div className="console-card">
										<div className="console-card-heading">
											<div>
												<h2>Email delivery</h2>
												<p>
													Verification, recovery and sign-in messages use the
													configured sender.
												</p>
											</div>
											<Badge
												tone={data.providers.email ? "success" : "neutral"}
											>
												{data.providers.email ? "Available" : "Not configured"}
											</Badge>
										</div>
										<div className="console-card-body text-xs text-muted-foreground leading-relaxed">
											{data.providers.email
												? "Email verification, password reset, magic links and one-time codes are available. Delivery credentials are managed securely on the server."
												: "Configure the email sender before relying on email verification, recovery, magic links or one-time codes."}
										</div>
									</div>
								</>
							)}
							{tab === "Social connections" && (
								<div className="space-y-6">
									{project && (
										<GoogleProviderSettingsConsole project={project} />
									)}
									<div className="console-card">
										<div className="console-card-heading">
											<div>
												<h2>
													{project
														? "Other social providers"
														: "Social sign-in"}
												</h2>
												<p>
													Provider availability follows this environment's
													secure server configuration.
												</p>
											</div>
										</div>
										{[
											...(!project ? [["Google", data.providers.google]] : []),
											...(project ? [["Apple", data.providers.apple]] : []),
											...(!project ? [["GitHub", data.providers.github]] : []),
											["Microsoft", data.providers.microsoft],
											["OpenID Connect", data.providers.oidc],
										].map(([name, enabled]) => (
											<div key={String(name)} className="console-setting-row">
												<div>
													<strong>{name}</strong>
													<p>
														{enabled
															? "Users can sign in with this provider."
															: "Provider credentials are not configured for this environment."}
													</p>
												</div>
												<Badge tone={enabled ? "success" : "neutral"}>
													{enabled ? "Configured" : "Not configured"}
												</Badge>
											</div>
										))}
										<div className="console-card-body text-xs text-muted-foreground">
											Configure OpenID Connect in{" "}
											{project ? "Integrations" : "Managed services"}. Your
											operator manages the other provider secrets.
										</div>
									</div>
								</div>
							)}
							{tab === "Passkeys" && (
								<div className="console-card">
									<div className="console-card-heading">
										<div>
											<h2>Passkeys</h2>
											<p>
												Users can sign in securely with a fingerprint, face
												recognition or security key.
											</p>
										</div>
										<KeyRound size={17} />
									</div>
									<div className="console-setting-row">
										<div>
											<strong>Passkey authentication</strong>
											<p>
												Available in account security. Each user manages their
												registered passkeys.
											</p>
										</div>
										<Badge
											tone={data.capabilities.passkeys ? "success" : "neutral"}
										>
											{data.capabilities.passkeys
												? "Available"
												: "Not available"}
										</Badge>
									</div>
									<div className="console-card-body text-xs text-muted-foreground">
										Passkeys are bound to your application origin. Moving an
										application to another domain may require new passkey
										registration.
									</div>
								</div>
							)}
							{tab === "Multi-factor" && (
								<div className="console-card">
									<div className="console-card-heading">
										<div>
											<h2>Multi-factor authentication</h2>
											<p>
												Protect sign-ins with an authenticator app and recovery
												codes.
											</p>
										</div>
										<ShieldCheck size={17} />
									</div>
									<div className="console-setting-row">
										<div>
											<strong>Enrollment policy</strong>
											<p>
												Optional lets users enroll from account security.
												Required applies to existing verified accounts with MFA
												already enrolled.
											</p>
										</div>
										<AppSelect
											aria-label="MFA enrollment policy"
											className="console-select"
											value={policy.mfaMode}
											disabled={busy}
											onValueChange={(selection) =>
												change("mfaMode", selection as AuthPolicy["mfaMode"])
											}
										>
											<AppSelectOption value="optional">
												Optional
											</AppSelectOption>
											<AppSelectOption value="required">
												Required
											</AppSelectOption>
										</AppSelect>
									</div>
									<div className="console-card-body text-xs text-muted-foreground leading-relaxed">
										To require MFA, first close public sign-ups, require email
										verification, and enroll every active account. Existing
										enrollment cannot be disabled while this policy is required.
									</div>
								</div>
							)}
							{tab === "Account security" && project && (
								<>
									<div className="console-card mb-6">
										<div className="console-card-heading">
											<div>
												<h2>Phone verification</h2>
												<p>
													Enable SMS, email delivery and verified email
													addresses first. Check your monthly SMS allowance
													before requiring codes.
												</p>
											</div>
										</div>
										<Setting
											title="Sign up with SMS"
											description="New users prove their phone number, then enter a separate email code. Existing accounts must sign in first."
											checked={phone.phoneSignUp}
											disabled={
												busy ||
												(!phone.phoneSignUp &&
													(!phoneAvailable ||
														!policy.signUpEnabled ||
														policy.mfaMode === "required"))
											}
											onChange={(phoneSignUp) =>
												change("phoneAuthentication", { ...phone, phoneSignUp })
											}
										/>
										<Setting
											title="Use SMS as a second factor"
											description="Require an extra code for accounts with a verified phone and no authenticator. This turns off SMS-only sign-in. If messages are unavailable, affected users cannot finish sign-in."
											checked={phone.smsSecondFactor}
											disabled={
												busy || (!phoneAvailable && !phone.smsSecondFactor)
											}
											onChange={(smsSecondFactor) =>
												change("phoneAuthentication", {
													...phone,
													smsSecondFactor,
												})
											}
										/>
									</div>
									<div className="console-card mb-6">
										<div className="console-card-heading">
											<div>
												<h2>Sign-in tasks</h2>
												<p>
													Users receive a session after they finish all required
													steps. Require verified email addresses first. Use
													hosted sign-in or add the task routes to your app
													before turning these on.
												</p>
											</div>
										</div>
										<Setting
											title="Set up MFA at sign-in"
											description="Ask people without a second factor to set up an authenticator app. Existing required MFA rules still apply."
											disabled={
												busy ||
												(!policy.requireEmailVerification &&
													!policy.sessionTasks?.requireMfaEnrollment)
											}
											checked={!!policy.sessionTasks?.requireMfaEnrollment}
											onChange={(requireMfaEnrollment) =>
												change("sessionTasks", {
													...policy.sessionTasks,
													requireMfaEnrollment,
												})
											}
										/>
										<Setting
											title="Choose an organization"
											description="Ask members to select a current organization when signing in. People without memberships can still sign in and accept invitations."
											disabled={
												busy ||
												(!policy.requireEmailVerification &&
													!policy.sessionTasks?.selectOrganization)
											}
											checked={!!policy.sessionTasks?.selectOrganization}
											onChange={(selectOrganization) =>
												change("sessionTasks", {
													...policy.sessionTasks,
													selectOrganization,
												})
											}
										/>
									</div>
									<AccountControls
										value={policy.accountSecurity ?? {}}
										busy={busy}
										canVerify={
											policy.requireEmailVerification &&
											(data.providers.email || policy.mfaMode === "required")
										}
										change={(value) => change("accountSecurity", value)}
									/>
								</>
							)}
							{tab === "Support access" && project && (
								<div className="console-card">
									<div className="console-card-heading">
										<div>
											<h2>Connected-app support</h2>
											<p>
												Open an existing support session in this application's
												own interface.
											</p>
										</div>
									</div>
									<div className="console-card-body space-y-4">
										<p className="text-sm text-muted-foreground">
											Install the support integration and persistent banner in
											your app, then register its callback here. Support
											sessions last up to 15 minutes and retain the acting
											administrator.
										</p>
										<label className="block text-sm" htmlFor="support-callback">
											Application callback URL
										</label>
										<input
											id="support-callback"
											className="console-select w-full"
											type="url"
											placeholder="https://your-app.example/api/allauth/support/callback"
											value={policy.supportAccess?.callbackUrl || ""}
											disabled={busy}
											onChange={(event) =>
												change(
													"supportAccess",
													event.target.value
														? {
																...policy.supportAccess,
																enabled: policy.supportAccess?.enabled ?? false,
																callbackUrl: event.target.value,
															}
														: undefined,
												)
											}
											aria-describedby="support-callback-help"
											aria-invalid={invalidSupportCallback || undefined}
										/>
										<p
											id="support-callback-help"
											className="text-xs text-muted-foreground"
										>
											Use a registered application origin and the exact proxy
											path ending in /support/callback.
										</p>
										{invalidSupportCallback && (
											<p role="alert" className="text-xs text-destructive">
												Enter an exact HTTPS callback ending in
												/support/callback, without a query or fragment.
											</p>
										)}
									</div>
									<Setting
										title="Enable connected-app support"
										description="Allow authorized administrators to open support sessions in the registered app."
										checked={policy.supportAccess?.enabled ?? false}
										disabled={
											busy ||
											!supportCallbackSchema.safeParse(
												policy.supportAccess?.callbackUrl,
											).success
										}
										onChange={(enabled) =>
											policy.supportAccess &&
											change("supportAccess", {
												...policy.supportAccess,
												enabled,
											})
										}
									/>
								</div>
							)}
							{tab === "Sessions" && (
								<div className="console-card">
									<div className="console-card-heading">
										<div>
											<h2>Session lifetime</h2>
											<p>
												Choose how long users stay signed in before
												authenticating again.
											</p>
										</div>
									</div>
									<div className="console-setting-row">
										<div>
											<strong>Lifetime in minutes</strong>
											<p>
												Between 15 minutes and 30 days. Applies to new and
												refreshed sessions.
											</p>
										</div>
										<input
											className="console-select w-28"
											type="number"
											aria-label="Session lifetime in minutes"
											min={15}
											max={43200}
											step={1}
											value={policy.sessionExpiresInSeconds / 60}
											disabled={busy}
											onChange={(event) =>
												change(
													"sessionExpiresInSeconds",
													Math.round(Number(event.target.value) * 60),
												)
											}
										/>
									</div>
									<div className="console-card-body text-xs text-muted-foreground">
										{(policy.sessionExpiresInSeconds / 86400).toLocaleString(
											undefined,
											{ maximumFractionDigits: 2 },
										)}{" "}
										days. To end existing access immediately, revoke sessions
										from Users or Sessions.
									</div>
								</div>
							)}
						</>
					) : (
						<>
							<div className="console-card">
								<div className="console-card-heading">
									<div>
										<h2>Organization creation</h2>
										<p>
											Control how new organizations are created in this
											environment.
										</p>
									</div>
									<CircleCheck size={17} />
								</div>
								<div className="console-setting-row">
									<div>
										<strong>Who can create organizations?</strong>
										<p>
											Every organization requires a verified owner. Existing
											organizations and membership remain available.
										</p>
									</div>
									<AppSelect
										className="console-select"
										aria-label="Organization creation policy"
										value={policy.organizationCreation}
										disabled={busy}
										onValueChange={(selection) =>
											change(
												"organizationCreation",
												selection as AuthPolicy["organizationCreation"],
											)
										}
									>
										<AppSelectOption value="verified-users">
											Verified users
										</AppSelectOption>
										<AppSelectOption value="admins-only">
											Administrators only
										</AppSelectOption>
										<AppSelectOption value="disabled">Disabled</AppSelectOption>
									</AppSelect>
								</div>
							</div>
							<div className="console-card mt-6">
								<div className="console-card-heading">
									<div>
										<h2>Membership & roles</h2>
										<p>
											Organizations support owners, administrators, members and
											custom permissions.
										</p>
									</div>
								</div>
								<div className="console-card-body text-xs text-muted-foreground leading-relaxed">
									Manage members, teams, invitations and custom roles from an
									organization's detail panel. Directory-managed membership is
									controlled by its connected identity provider.
								</div>
							</div>
						</>
					)}
					{dirty && (
						<div className="console-unsaved">
							<span>Unsaved changes in {data.scope.name}</span>
							{invalidAccountSecurity && (
								<span role="alert">
									{policy.accountSecurity?.profileEmails &&
									(!policy.requireEmailVerification || !data.providers.email)
										? "Additional addresses require email delivery and verification."
										: "Check Account security before saving."}
								</span>
							)}
							<Button
								type="button"
								className="console-primary"
								disabled={cannotSave}
								onClick={() => void save()}
							>
								{busy ? "Saving…" : "Save changes"}
							</Button>
						</div>
					)}
				</>
			)}
		</>
	);
}
function Setting({
	title,
	description,
	checked,
	onChange,
	disabled,
}: {
	title: string;
	description: string;
	checked: boolean;
	onChange: (value: boolean) => void;
	disabled?: boolean;
}) {
	return (
		<div className="console-setting-row">
			<div>
				<strong>{title}</strong>
				<p>{description}</p>
			</div>
			<Switch
				aria-label={title}
				checked={checked}
				disabled={disabled}
				onCheckedChange={onChange}
			/>
		</div>
	);
}

function AccountControls({
	value,
	busy,
	canVerify,
	change,
}: {
	value: AccountSecurity;
	busy: boolean;
	canVerify: boolean;
	change(next: AccountSecurity): void;
}) {
	const lockout = value.passwordLockout;
	const invalid =
		value.idleSeconds &&
		value.absoluteSeconds &&
		value.idleSeconds > value.absoluteSeconds;
	function numberField(
		title: string,
		current: number,
		min: number,
		max: number,
		update: (next: number) => void,
	) {
		const valid = Number.isInteger(current) && current >= min && current <= max;
		return (
			<label className="console-setting-row" key={title}>
				<span>
					<strong>{title}</strong>
					<span className="block text-xs text-muted-foreground">
						Enter a whole number from {min} to {max}.
					</span>
				</span>
				<input
					className="console-select w-28"
					type="number"
					aria-label={title}
					min={min}
					max={max}
					step={1}
					value={Number.isNaN(current) ? "" : current}
					disabled={busy}
					onChange={(event) => update(event.target.valueAsNumber)}
					aria-invalid={!valid || undefined}
				/>
			</label>
		);
	}
	return (
		<>
			<div className="console-card mb-6">
				<div className="console-card-heading">
					<div>
						<h2>Password sign-in</h2>
						<p>
							These checks run independently of IP limits and monitoring mode.
							Other sign-in methods and password recovery stay available.
						</p>
					</div>
				</div>
				<Setting
					title="Lock repeated password failures"
					description="Count incorrect passwords for each account across IP addresses, email aliases and usernames."
					checked={!!lockout}
					disabled={busy}
					onChange={(on) =>
						change({
							...value,
							passwordLockout: on
								? { maxFailures: 5, windowSeconds: 900, blockSeconds: 900 }
								: undefined,
						})
					}
				/>
				{lockout && (
					<>
						{numberField(
							"Failed attempts",
							lockout.maxFailures,
							3,
							100,
							(maxFailures) =>
								change({
									...value,
									passwordLockout: { ...lockout, maxFailures },
								}),
						)}
						{numberField(
							"Failure window in seconds",
							lockout.windowSeconds,
							60,
							86400,
							(windowSeconds) =>
								change({
									...value,
									passwordLockout: { ...lockout, windowSeconds },
								}),
						)}
						{numberField(
							"Lock duration in seconds",
							lockout.blockSeconds,
							60,
							86400,
							(blockSeconds) =>
								change({
									...value,
									passwordLockout: { ...lockout, blockSeconds },
								}),
						)}
					</>
				)}
				<Setting
					title="Verify unfamiliar devices"
					description="Require a fresh second factor for password sign-ins without a recognized device cookie, including first use. People without MFA must use an email code or another verified sign-in method. Offer that option in your app before enabling."
					checked={!!value.verifyNewDevices}
					disabled={busy || (!canVerify && !value.verifyNewDevices)}
					onChange={(verifyNewDevices) =>
						change({ ...value, verifyNewDevices })
					}
				/>
				{!canVerify && (
					<p className="console-card-body text-sm">
						Require verified email addresses and configure email delivery or
						require MFA to use this check.
					</p>
				)}
			</div>
			<div className="console-card">
				<div className="console-card-heading">
					<div>
						<h2>Session limits</h2>
						<p>
							The earliest deadline wins. Idle limits apply on session checks
							and renewals. Absolute limits start at the next sign-in. Revoke
							existing sessions to end access immediately.
						</p>
					</div>
				</div>
				{(
					[
						[
							"idleSeconds",
							"Idle timeout",
							"End a session after this long without a session check, account switch or renewal.",
							60,
							2592000,
							1800,
						],
						[
							"absoluteSeconds",
							"Absolute lifetime",
							"End a session even if the user remains active. Rolling refresh cannot extend this deadline.",
							300,
							31536000,
							86400,
						],
						[
							"reverificationSeconds",
							"Recent sign-in",
							"Confirm identity before sensitive changes. Password users can verify in place with their password and an authenticator code if enrolled. Others must sign in again.",
							60,
							86400,
							300,
						],
					] as const
				).map(([field, title, description, min, max, initial]) => (
					<div key={field}>
						<Setting
							title={title}
							description={description}
							checked={value[field] !== undefined}
							disabled={busy}
							onChange={(on) =>
								change({ ...value, [field]: on ? initial : undefined })
							}
						/>
						{value[field] !== undefined &&
							numberField(
								title + " in seconds",
								value[field],
								min,
								max,
								(next) => change({ ...value, [field]: next }),
							)}
					</div>
				))}
				{invalid && (
					<p
						className="console-card-body text-sm text-destructive"
						role="alert"
					>
						The idle timeout cannot exceed the absolute lifetime.
					</p>
				)}
			</div>
		</>
	);
}
