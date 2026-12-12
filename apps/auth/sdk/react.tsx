"use client";

import { DeviceAccounts } from "./device-accounts";
import type { AllAuthLocalization } from "./localization";
import {
	AllAuthLocalizationProvider,
	useAllAuthLocalization,
} from "./localization";

export type { AllAuthLocalization, AllAuthMessageKey } from "./localization";
export { AllAuthLocalizationProvider, useAllAuthLocalization };

import {
	PhoneSettings,
	PhoneSignIn,
	PhoneSignUp,
	SmsFactor,
	useRegistrationChallenge,
	useSmsChallenge,
} from "./phone";

export {
	PhoneSettings,
	PhoneSignIn,
	PhoneSignUp,
	SmsFactor,
	useRegistrationChallenge,
	useSmsChallenge,
};

import {
	ArrowRight,
	Check,
	ChevronLeft,
	Eye,
	EyeOff,
	KeyRound,
	LockKeyhole,
	UserRound,
} from "lucide-react";
import type { CSSProperties, FormEvent, ReactNode } from "react";
import {
	createContext,
	useCallback,
	useContext,
	useEffect,
	useId,
	useMemo,
	useRef,
	useState,
} from "react";
import { signInWithPopup } from "./oauth-popup";
import { TenantBillingPanel } from "./tenant-billing-panel";

export { signInWithPopup } from "./oauth-popup";

import { AllAuthWordmark } from "./allauth-wordmark";
import type { AllAuthPublicBranding, AllAuthRegistration } from "./branding";
import {
	brandForeground,
	brandLinkColor,
	publicRegistration,
	publicSDKConfiguration,
} from "./branding";
import { googleIcon } from "./google-icon";
import type { AllAuthPasswordPolicy } from "./password-policy";
import {
	defaultPasswordPolicy,
	passwordPolicyDescription,
	passwordPolicyError,
} from "./password-policy";

export type { AllAuthPublicBranding } from "./branding";
export type { AllAuthPasswordPolicy } from "./password-policy";

import { useAuthReturnTo, withAuthReturnTo } from "./auth-return";
import { AvatarUpload } from "./avatar-upload";
import { createAllAuthClient } from "./client";
import { Dialog } from "./dialog";
import type { OrganizationHeaderProps } from "./header";
import {
	Avatar,
	AvatarUserButton,
	CompactOrganizationSwitcher,
	safeAvatar,
} from "./header";
import { addNativePasskey } from "./passkey";
import { SupportBanner } from "./support-banner";

export {
	resolveAuthReturnTo,
	safeAuthReturnTo,
	useAuthReturnTo,
	withAuthReturnTo,
} from "./auth-return";

import type { InvitationSetup } from "./invitations";
import { acceptInvitationAndEnter } from "./invitations";

export type { AccountSettingsProps } from "./account-settings";
export { AccountSettings } from "./account-settings";
export { AvatarUpload } from "./avatar-upload";
export type { HeaderOrganization, OrganizationHeaderProps } from "./header";
export {
	OrganizationProfile,
	OrganizationProfileModal,
} from "./organization-profile";

import type {
	AllAuthClient,
	AllAuthClientError,
	AllAuthDeviceSecurity,
	AllAuthPermissions,
	AllAuthProfileEmailRequest,
	AllAuthProfileEmails,
	AllAuthSession,
	AllAuthSessionTask,
	AllAuthTaskEnrollment,
} from "./client";

export type {
	AllAuthAgentTask,
	AllAuthClient,
	AllAuthClientError,
	AllAuthDeviceAccount,
	AllAuthDeviceSecurity,
	AllAuthOrganization,
	AllAuthOrganizationMember,
	AllAuthPermissions,
	AllAuthProfileEmailRequest,
	AllAuthProfileEmails,
	AllAuthPublicMetadata,
	AllAuthSession,
	AllAuthSessionState,
	AllAuthSessionTask,
	AllAuthSessionTaskName,
	AllAuthTaskEnrollment,
	AllAuthTaskScope,
	AllAuthTrustedDevice,
	AllAuthUser,
} from "./client";
export type { TenantBillingScope, TenantBillingState } from "./tenant-billing";

import type { SafeSession } from "./helpers";
import {
	appCallback,
	appPath,
	authError,
	proxyBasePath,
	safeSessionResponse,
} from "./helpers";

export type AllAuthCapabilities = {
	/** Whether the project engine can start enterprise sign-in. */
	enterpriseSSO?: boolean;
	tenantBilling?: boolean;
	/** Verified secondary email contacts for opted-in projects. */
	profileEmails?: boolean;
	phoneSettings?: boolean;
	sms?: boolean;
	/** Enable dual verification at sign-up after the server confirms SMS availability. */
	phoneSignUp?: boolean;
	/** An additional sign-in factor for an enrolled number. Standalone SMS sign-in is suppressed. */
	smsSecondFactor?: boolean;
	botChallenge?: boolean;
	/** User-facing name of the configured OpenID Connect provider. */
	oidcLabel?: string;
	/** Offer an optional sign-in window when enabled by the environment administrator. */
	oauthPopup?: boolean;
	emailPassword: boolean;
	google: boolean;
	/** True only when this environment has a native Apple provider configured. */
	apple?: boolean;
	appleProvider?: "apple" | null;
	/** True only when this environment has a native Microsoft provider configured. */
	microsoft?: boolean;
	microsoftProvider?: "microsoft" | null;
	/** The selected environment uses its own Google credentials, or the shared broker. */
	googleProvider?: "google" | "allauth" | null;
	organizations: boolean;
	twoFactor: boolean;
	/** False when the environment disallows registration; omitted by older servers. */
	signUpEnabled?: boolean;
	/** Optional new-account admission and explicit terms agreement. */
	registration?: AllAuthRegistration;
	/** Whether password signup must wait for email verification; older servers default to true. */
	emailVerificationRequired?: boolean;
	/** True only when the native server has profile image storage configured. */
	profileImageUpload?: boolean;
	profileImageOwnershipAndDeletion?: boolean;
	/** Rules for signup and replacement passwords; omitted by older servers. */
	passwordPolicy?: AllAuthPasswordPolicy;
};
/** Optional application branding shared by the embedded authentication forms. */
export type AllAuthBranding = { name?: string; logo?: ReactNode };
/** Resolved presentation settings; favicon URLs are exposed without changing the host document. */
export type AllAuthResolvedBranding = Partial<AllAuthPublicBranding> &
	AllAuthBranding;
export type AllAuthProviderProps = {
	/** Optional authentication form language and text overrides. Defaults to English. */
	localization?: AllAuthLocalization;
	children: ReactNode;
	basePath?: string;
	signInUrl?: string;
	afterSignInUrl?: string;
	afterSignUpUrl?: string;
	profileUrl?: string;
	capabilities?: AllAuthCapabilities;
	branding?: AllAuthBranding;
	/** Show the persistent support banner when the server proxy enables supportAccess. */
	supportAccess?: boolean;
};

type AllAuthContextValue = {
	client: AllAuthClient;
	basePath: string;
	signInUrl: string;
	afterSignInUrl: string;
	afterSignUpUrl: string;
	profileUrl: string;
	capabilities: AllAuthCapabilities | null;
	branding?: AllAuthResolvedBranding;
	publicBranding: AllAuthPublicBranding | null;
	configError: string;
	reloadConfig: () => void;
	challenge: boolean;
	challengeMethods?: string[];
	sessionTask: boolean;
	setSessionTask: (value: boolean) => void;
	setChallenge: (value: boolean, methods?: string[]) => void;
};
const AllAuthContext = createContext<AllAuthContextValue | null>(null);

/** Share one cookie-based client across the embedding app's account components. */
export function AllAuthProvider({
	children,
	localization,
	basePath = "/api/allauth",
	signInUrl = "/sign-in",
	afterSignInUrl = "/",
	afterSignUpUrl = "/",
	profileUrl = "/account",
	capabilities: configured,
	branding,
	supportAccess = false,
}: AllAuthProviderProps) {
	const path = proxyBasePath(basePath);
	const [challenge, setChallenge] = useState(false);
	const [sessionTask, setSessionTask] = useState(false);
	const [challengeMethods, setChallengeMethods] = useState<
		string[] | undefined
	>();
	const [capabilities, setCapabilities] = useState<AllAuthCapabilities | null>(
		configured ?? null,
	);
	const [publicBranding, setPublicBranding] =
		useState<AllAuthPublicBranding | null>(null);
	const [configError, setConfigError] = useState("");
	const [configVersion, setConfigVersion] = useState(0);
	const client = useMemo(
		() =>
			createAllAuthClient(
				path,
				(methods) => {
					setSessionTask(false);
					setChallengeMethods(methods);
					setChallenge(true);
				},
				() => {
					setChallenge(false);
					setSessionTask(true);
				},
			),
		[path],
	);
	useEffect(() => {
		setSessionTask(
			new URLSearchParams(window.location.search).get("challenge") ===
				"session-task",
		);
		setChallenge(
			["two-factor", "broker-two-factor"].includes(
				new URLSearchParams(window.location.search).get("challenge") || "",
			),
		);
	}, []);
	useEffect(() => {
		if (configured) {
			setCapabilities(configured);
			setPublicBranding(null);
			setConfigError("");
			return;
		}
		const controller = new AbortController();
		setCapabilities(null);
		setPublicBranding(null);
		setConfigError("");
		fetch(`${path}/sdk/config`, {
			credentials: "same-origin",
			cache: "no-store",
			signal: controller.signal,
		})
			.then(async (response) => {
				if (!response.ok)
					throw new Error("Sign-in options could not be loaded.");
				const data: unknown = await response.json();
				const settings = publicSDKConfiguration(data);
				if (controller.signal.aborted) return;
				setCapabilities(settings.capabilities);
				setPublicBranding(settings.branding);
			})
			.catch((error: unknown) => {
				if (!controller.signal.aborted) setConfigError(authError(error));
			});
		return () => controller.abort();
	}, [path, configured, configVersion]);
	const resolvedBranding = useMemo<AllAuthResolvedBranding | undefined>(() => {
		if (!publicBranding && !branding) return undefined;
		return {
			...publicBranding,
			name: branding?.name ?? publicBranding?.name,
			logo:
				branding?.logo === undefined ? (
					publicBranding &&
					(publicBranding.logoUrl || publicBranding.logoDarkUrl) ? (
						<ManagedBrandLogo branding={publicBranding} />
					) : undefined
				) : (
					branding.logo
				),
		};
	}, [publicBranding, branding]);
	const value = {
		client,
		basePath: path,
		signInUrl: appPath(signInUrl),
		afterSignInUrl: appPath(afterSignInUrl),
		afterSignUpUrl: appPath(afterSignUpUrl),
		profileUrl: appPath(profileUrl),
		capabilities,
		branding: resolvedBranding,
		publicBranding,
		configError,
		reloadConfig: () => setConfigVersion((version) => version + 1),
		challenge,
		challengeMethods,
		sessionTask,
		setSessionTask,
		setChallenge: (value: boolean, methods?: string[]) => {
			setChallengeMethods(methods);
			setChallenge(value);
		},
	};
	return (
		<AllAuthContext.Provider value={value}>
			<AllAuthLocalizationProvider localization={localization}>
				{supportAccess && <SupportBanner basePath={path} />}
				{children}
			</AllAuthLocalizationProvider>
		</AllAuthContext.Provider>
	);
}

/** Access the native client and public configuration without browser credentials. */
export function useAllAuth() {
	const context = useContext(AllAuthContext);
	if (!context)
		throw new Error("AllAuth components must be inside AllAuthProvider.");
	return context;
}

/** Read the current session. Unknown and failed reads remain distinct from sign-out. */
export function useSession() {
	const state = useAllAuth().client.useSession();
	return {
		...state,
		isSignedIn:
			state.isPending || state.error ? undefined : state.data !== null,
	};
}

/** Observe the current public user using the provider's shared session request. */
export function useUser() {
	const { data, ...state } = useSession();
	return { ...state, user: state.isSignedIn ? (data?.user ?? null) : null };
}

/** Observe the active organization and its bounded summary collections. */
export function useOrganization() {
	return useAllAuth().client.useActiveOrganization();
}

/** Observe the current user's organization list. */
export function useOrganizationList() {
	return useAllAuth().client.useListOrganizations();
}

/** Observe the signed-in user's membership in the active organization. */
export function useMembership() {
	return useAllAuth().client.useActiveMember();
}

/** Check a permission for presentation. Enforce the same permission on the server. */
export function usePermission(
	permissions: AllAuthPermissions,
	organizationId?: string,
) {
	const { client } = useAllAuth();
	const session = useSession();
	const revision = client.useOrganizationRevision();
	const scope = organizationId ?? session.data?.session.activeOrganizationId;
	const serialized = JSON.stringify(permissions);
	const [version, setVersion] = useState(0);
	const refetch = useCallback(() => setVersion((value) => value + 1), []);
	// Replacing the request identity immediately hides the prior decision, even
	// before an outstanding request can be aborted by the effect cleanup.
	const request = useMemo(() => {
		if (!session.isSignedIn || session.isRefetching || !scope) return null;
		return {
			organizationId: scope,
			permissions: JSON.parse(serialized) as AllAuthPermissions,
		};
	}, [
		client,
		session.data,
		session.isSignedIn,
		session.isRefetching,
		scope,
		serialized,
		revision,
		version,
	]);
	const [decision, setDecision] = useState<{
		request: NonNullable<typeof request>;
		allowed: boolean;
		error: AllAuthClientError | null;
	}>();
	useEffect(() => {
		if (!request) return;
		const controller = new AbortController();
		void client.organization
			.hasPermission(request, { signal: controller.signal })
			.then((result) => {
				if (!controller.signal.aborted)
					setDecision({
						request,
						allowed: result.data?.success === true,
						error: result.error,
					});
			});
		return () => controller.abort();
	}, [client, request]);
	const current = decision?.request === request ? decision : undefined;
	return {
		allowed: current?.allowed === true,
		error: session.error ?? current?.error ?? null,
		isPending:
			session.isPending || session.isRefetching || (!!request && !current),
		refetch,
	};
}

/** Request recovery using the application's own email callback route. */
export function ForgotPassword({
	className = "",
	style,
	resetPasswordUrl = "/reset-password",
	signInUrl,
	afterSignInUrl: target,
	title,
	subtitle,
	logo,
}: AuthAppearance & { resetPasswordUrl?: string }) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const {
		client,
		signInUrl: configuredSignIn,
		afterSignInUrl,
		basePath,
		branding,
		publicBranding,
	} = useAllAuth();
	const { intent } = useAuthReturnTo(target, afterSignInUrl, basePath);
	const id = useId();
	const [email, setEmail] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const submit = async (event: FormEvent) => {
		event.preventDefault();
		setBusy(true);
		setError("");
		setMessage("");
		try {
			const result = await client.requestPasswordReset({
				email: email.trim(),
				redirectTo: appCallback(
					withAuthReturnTo(resetPasswordUrl, intent),
					window.location.origin,
				),
			});
			if (result.error) throw result.error;
			setMessage(t("recoverySent"));
		} catch (cause) {
			setError(errorText(cause, authError(cause)));
		} finally {
			setBusy(false);
		}
	};
	const name = branding?.name?.trim();
	return (
		<section
			{...attributes}
			className={`allauth allauth-card allauth-auth-card ${className}`}
			style={authCardStyle(style, publicBranding)}
			aria-label={t("recoveryTitle")}
		>
			<AuthHeader
				title={title}
				subtitle={subtitle}
				logo={logo}
				defaultTitle={name ? t("resetFor", { name }) : t("resetTitle")}
				defaultSubtitle={t("resetDescription")}
			/>
			<div className="allauth-auth-body">
				<Notice message={error} error />
				<Notice message={message} />
				<form className="allauth-auth-form" onSubmit={submit}>
					<Field label={t("email")} id={id}>
						<input
							id={id}
							type="email"
							placeholder={t("emailPlaceholder")}
							autoComplete="email"
							required
							value={email}
							onChange={(event) => setEmail(event.target.value)}
							disabled={busy}
						/>
					</Field>
					<button type="submit" className="allauth-primary" disabled={busy}>
						{busy ? t("requesting") : t("sendReset")}
						<ArrowRight size={16} aria-hidden="true" />
					</button>
				</form>
			</div>
			<AuthFooter>
				<p>
					<a href={withAuthReturnTo(signInUrl ?? configuredSignIn, intent)}>
						{t("backToSignIn")}
					</a>
				</p>
			</AuthFooter>
		</section>
	);
}

/** Consume the native reset token supplied by the mailed callback. */
export function ResetPassword({
	className = "",
	style,
	token,
	signInUrl,
	afterSignInUrl: target,
	title,
	subtitle,
	logo,
}: AuthAppearance & { token?: string }) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const {
		client,
		signInUrl: configuredSignIn,
		afterSignInUrl,
		basePath,
		branding,
		publicBranding,
		capabilities,
	} = useAllAuth();
	const passwordPolicy = capabilities?.passwordPolicy ?? defaultPasswordPolicy;
	const { intent } = useAuthReturnTo(target, afterSignInUrl, basePath);
	const id = useId();
	const [password, setPassword] = useState("");
	const [confirmation, setConfirmation] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [done, setDone] = useState(false);
	const submit = async (event: FormEvent) => {
		event.preventDefault();
		setError("");
		if (!capabilities) {
			setError(t("passwordRulesLoading"));
			return;
		}
		if (password !== confirmation) {
			setError(t("passwordMismatch"));
			return;
		}
		const invalidPassword = passwordPolicyError(password, passwordPolicy, t);
		if (invalidPassword) {
			setError(invalidPassword);
			return;
		}
		const resetToken =
			token || new URLSearchParams(window.location.search).get("token");
		if (!resetToken) {
			setError(t("resetLinkRequired"));
			return;
		}
		setBusy(true);
		try {
			const result = await client.resetPassword({
				token: resetToken,
				newPassword: password,
			});
			if (result.error) throw result.error;
			setPassword("");
			setConfirmation("");
			setDone(true);
		} catch (cause) {
			setError(errorText(cause, authError(cause)));
		} finally {
			setBusy(false);
		}
	};
	const name = branding?.name?.trim();
	return (
		<section
			{...attributes}
			className={`allauth allauth-card allauth-auth-card ${className}`}
			style={authCardStyle(style, publicBranding)}
			aria-label={t("newPassword")}
		>
			<AuthHeader
				title={title}
				subtitle={subtitle}
				logo={logo}
				defaultTitle={t("choosePassword")}
				defaultSubtitle={
					name ? t("passwordFor", { name }) : t("passwordDescription")
				}
			/>
			<div className="allauth-auth-body">
				<Notice message={error} error />
				{done ? (
					<Notice message={t("passwordSaved")} />
				) : (
					<form className="allauth-auth-form" onSubmit={submit}>
						<PasswordField
							label={t("newPassword")}
							id={`${id}-password`}
							value={password}
							onChange={setPassword}
							autoComplete="new-password"
							minLength={passwordPolicy.minLength}
							maxLength={passwordPolicy.maxLength}
							disabled={busy || !capabilities}
						/>
						<p className="allauth-muted">
							{passwordPolicyDescription(passwordPolicy, t)}
						</p>
						<Field label={t("confirmPassword")} id={`${id}-confirm`}>
							<input
								id={`${id}-confirm`}
								type="password"
								placeholder={t("confirmPasswordPlaceholder")}
								minLength={passwordPolicy.minLength}
								maxLength={passwordPolicy.maxLength}
								required
								autoComplete="new-password"
								value={confirmation}
								onChange={(event) => setConfirmation(event.target.value)}
								disabled={busy || !capabilities}
							/>
						</Field>
						<button
							type="submit"
							className="allauth-primary"
							disabled={busy || !capabilities}
						>
							{busy ? t("saving") : t("changePassword")}
							<ArrowRight size={16} aria-hidden="true" />
						</button>
					</form>
				)}
			</div>
			<AuthFooter>
				<p>
					<a href={withAuthReturnTo(signInUrl ?? configuredSignIn, intent)}>
						{t("backToSignIn")}
					</a>
				</p>
			</AuthFooter>
		</section>
	);
}

function SecuritySettings({
	user,
}: {
	user: { id: string; twoFactorEnabled?: boolean | null };
}) {
	const { client, capabilities } = useAllAuth();
	const id = useId();
	const [password, setPassword] = useState("");
	const [code, setCode] = useState("");
	const [setup, setSetup] = useState<{
		totpURI: string;
		backupCodes: string[];
	}>();
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const passkeys = client.useListPasskeys();
	const run = async (action: () => Promise<void>) => {
		setBusy(true);
		setError("");
		setMessage("");
		try {
			await action();
		} catch (cause) {
			setError(authError(cause));
		} finally {
			setPassword("");
			setBusy(false);
		}
	};
	const begin = (event: FormEvent) => {
		event.preventDefault();
		void run(async () => {
			const result = await client.twoFactor.enable(
				password ? { password } : {},
			);
			if (result.error) throw result.error;
			if (
				!result.data ||
				result.data.method !== "totp" ||
				!result.data.totpURI ||
				!result.data.backupCodes
			)
				throw new Error("Authenticator setup is unavailable.");
			setSetup(result.data);
		});
	};
	const verify = (event: FormEvent) => {
		event.preventDefault();
		void run(async () => {
			const result = await client.twoFactor.verifyTotp({
				code: code.trim(),
				trustDevice: false,
			});
			if (result.error) throw result.error;
			setCode("");
			setSetup(undefined);
			setMessage(
				"Two-factor authentication enabled. Keep your backup codes in a safe place.",
			);
			await client.getSession();
		});
	};
	return (
		<div className="allauth-stack">
			<Notice message={error} error />
			<Notice message={message} />
			{capabilities?.twoFactor && (
				<details className="allauth-security-detail">
					<summary>
						Two-factor authentication{" "}
						{user.twoFactorEnabled ? "· Enabled" : "· Not enabled"}
					</summary>
					<div className="allauth-stack">
						{setup ? (
							<>
								<p>
									Add this account to your authenticator before verifying the
									first code. Save the backup codes before continuing.
								</p>
								<Field label="Authenticator setup URI" id={`${id}-uri`}>
									<input id={`${id}-uri`} value={setup.totpURI} readOnly />
								</Field>
								<Field label="Manual setup key" id={`${id}-secret`}>
									<input
										id={`${id}-secret`}
										value={
											new URL(setup.totpURI).searchParams.get("secret") || ""
										}
										readOnly
									/>
								</Field>
								<pre
									style={{ overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}
								>
									{setup.backupCodes.join("\n")}
								</pre>
								<form
									className="allauth-stack allauth-security-form"
									onSubmit={verify}
								>
									<Field label="Authenticator code" id={`${id}-code`}>
										<input
											id={`${id}-code`}
											value={code}
											onChange={(event) => setCode(event.target.value)}
											autoComplete="one-time-code"
											inputMode="numeric"
											pattern="[0-9]{6}"
											required
											disabled={busy || !capabilities}
										/>
									</Field>
									<button
										type="submit"
										className="allauth-compact-button"
										disabled={busy || !capabilities}
									>
										Verify and enable
									</button>
								</form>
							</>
						) : (
							<form
								className="allauth-stack allauth-security-form"
								onSubmit={
									user.twoFactorEnabled
										? (event) => {
												event.preventDefault();
												void run(async () => {
													const result = await client.twoFactor.disable(
														password ? { password } : {},
													);
													if (result.error) throw result.error;
													setMessage("Two-factor authentication disabled.");
													await client.getSession();
												});
											}
										: begin
								}
							>
								<Field
									label="Current password (if you have one)"
									id={`${id}-factor-password`}
								>
									<input
										id={`${id}-factor-password`}
										type="password"
										autoComplete="current-password"
										value={password}
										onChange={(event) => setPassword(event.target.value)}
										disabled={busy || !capabilities}
									/>
								</Field>
								<button
									type="submit"
									className="allauth-compact-button"
									disabled={busy || !capabilities}
								>
									{user.twoFactorEnabled
										? "Disable two-factor authentication"
										: "Set up authenticator"}
								</button>
							</form>
						)}
					</div>
				</details>
			)}
			<details className="allauth-security-detail">
				<summary>Passkeys</summary>
				<div className="allauth-stack">
					<p className="allauth-muted">
						Use a device or security key supported by your browser.
					</p>
					<button
						type="button"
						className="allauth-compact-button"
						disabled={busy || !capabilities}
						onClick={() =>
							void run(async () => {
								await addNativePasskey(client);
								setMessage("Passkey added.");
								await passkeys.refetch();
							})
						}
					>
						Add a passkey
					</button>
					{passkeys.isPending ? (
						<Loading />
					) : passkeys.error ? (
						<Notice message={authError(passkeys.error)} error />
					) : (
						passkeys.data?.map((passkey) => (
							<div key={passkey.id} className="allauth-passkey-row">
								<span>{passkey.name || "Passkey"}</span>
								<button
									type="button"
									className="allauth-secondary allauth-compact-button"
									disabled={busy || !capabilities}
									onClick={() =>
										void run(async () => {
											const result = await client.passkey.deletePasskey({
												id: passkey.id,
											});
											if (result.error) throw result.error;
											setMessage("Passkey removed.");
											await passkeys.refetch();
										})
									}
								>
									Remove
								</button>
							</div>
						))
					)}
				</div>
			</details>
		</div>
	);
}

type Appearance = { className?: string; style?: CSSProperties };
/** Optional navigation and presentation overrides for embedded sign-in and sign-up. */
export type AuthAppearance = Appearance & {
	title?: string;
	subtitle?: ReactNode;
	logo?: ReactNode;
	afterSignInUrl?: string;
	afterSignUpUrl?: string;
	signInUrl?: string;
	signUpUrl?: string;
	forgotPasswordUrl?: string;
};

function Notice({
	message,
	error = false,
}: {
	message: string;
	error?: boolean;
}) {
	return message ? (
		<p
			className={error ? "allauth-error" : "allauth-notice"}
			role={error ? "alert" : "status"}
		>
			{message}
		</p>
	) : null;
}
function Loading({ children }: { children?: ReactNode }) {
	const { t } = useAllAuthLocalization();

	return (
		<p role="status" className="allauth-muted">
			{children === undefined ? t("loading") : children}
		</p>
	);
}
function Field({
	label,
	children,
	id,
}: {
	label: string;
	children: ReactNode;
	id: string;
}) {
	return (
		<div className="allauth-field">
			<label htmlFor={id}>{label}</label>
			{children}
		</div>
	);
}
function ConfigState() {
	const { t } = useAllAuthLocalization();

	const { configError, reloadConfig } = useAllAuth();
	return configError ? (
		<>
			<Notice message={configError} error />
			<button
				type="button"
				className="allauth-secondary"
				onClick={reloadConfig}
			>
				{t("retry")}
			</button>
		</>
	) : (
		<Loading>{t("loadingOptions")}</Loading>
	);
}

type AuthCardStyle = CSSProperties & {
	"--allauth-brand-primary"?: string;
	"--allauth-brand-primary-dark"?: string;
	"--allauth-brand-foreground"?: string;
	"--allauth-brand-foreground-dark"?: string;
	"--allauth-brand-link"?: string;
	"--allauth-brand-link-dark"?: string;
};
function authCardStyle(
	style: CSSProperties | undefined,
	branding: AllAuthPublicBranding | null,
): AuthCardStyle | undefined {
	if (!branding?.primaryColor && !branding?.darkPrimaryColor) return style;
	return {
		...(branding.primaryColor
			? {
					"--allauth-brand-primary": branding.primaryColor,
					"--allauth-brand-foreground": brandForeground(branding.primaryColor),
					"--allauth-brand-link": brandLinkColor(
						branding.primaryColor,
						"light",
					),
				}
			: {}),
		...(branding.darkPrimaryColor
			? {
					"--allauth-brand-primary-dark": branding.darkPrimaryColor,
					"--allauth-brand-foreground-dark": brandForeground(
						branding.darkPrimaryColor,
					),
					"--allauth-brand-link-dark": brandLinkColor(
						branding.darkPrimaryColor,
						"dark",
					),
				}
			: {}),
		...style,
	};
}
function ManagedBrandLogo({ branding }: { branding: AllAuthPublicBranding }) {
	const { t } = useAllAuthLocalization();

	const light = branding.logoUrl ?? branding.logoDarkUrl;
	const dark = branding.logoDarkUrl ?? branding.logoUrl;
	if (!light || !dark) return null;
	return (
		<>
			<img
				className="allauth-logo-light"
				src={light}
				alt={t("logo", { name: branding.name })}
				width={128}
				height={40}
				decoding="async"
				referrerPolicy="no-referrer"
			/>
			<img
				className="allauth-logo-dark"
				src={dark}
				alt={t("logo", { name: branding.name })}
				width={128}
				height={40}
				decoding="async"
				referrerPolicy="no-referrer"
			/>
		</>
	);
}
function AuthFooter({ children }: { children?: ReactNode }) {
	const { t } = useAllAuthLocalization();

	const { publicBranding } = useAllAuth();
	const supportEmail = publicBranding?.supportEmail;
	const powered = publicBranding?.showPoweredBy === true;
	if (!children && !supportEmail && !powered) return null;
	return (
		<footer className="allauth-auth-footer">
			{children}
			{(supportEmail || powered) && (
				<div className="allauth-brand-footer">
					{supportEmail && (
						<a href={`mailto:${encodeURIComponent(supportEmail)}`}>
							{t("contactSupport")}
						</a>
					)}
					{powered && (
						<a
							className="allauth-attribution"
							href="https://allauth.co"
							target="_blank"
							rel="noopener noreferrer"
							aria-label={t("securedByAllAuth")}
						>
							<span>{t("securedBy")}</span>
							<AllAuthWordmark aria-hidden="true" />
						</a>
					)}
				</div>
			)}
		</footer>
	);
}

function AuthHeader({
	title,
	subtitle,
	logo,
	defaultTitle,
	defaultSubtitle,
}: {
	title?: string;
	subtitle?: ReactNode;
	logo?: ReactNode;
	defaultTitle: string;
	defaultSubtitle: ReactNode;
}) {
	const { branding } = useAllAuth();
	const mark = logo === undefined ? branding?.logo : logo;
	const description = subtitle === undefined ? defaultSubtitle : subtitle;
	return (
		<header className="allauth-auth-header">
			{mark && <div className="allauth-brand">{mark}</div>}
			<h2 className="allauth-title">{title ?? defaultTitle}</h2>
			{description && <p className="allauth-subtitle">{description}</p>}
		</header>
	);
}

function PasswordField({
	id,
	label,
	value,
	onChange,
	autoComplete,
	disabled,
	minLength,
	maxLength,
	autoFocus = false,
}: {
	id: string;
	label?: string;
	value: string;
	onChange: (value: string) => void;
	autoComplete: "current-password" | "new-password";
	disabled: boolean;
	minLength?: number;
	maxLength?: number;
	autoFocus?: boolean;
}) {
	const { t } = useAllAuthLocalization();

	const [visible, setVisible] = useState(false);
	return (
		<Field label={label ?? t("password")} id={id}>
			<div className="allauth-password-field">
				<input
					id={id}
					name="password"
					type={visible ? "text" : "password"}
					placeholder={
						autoComplete === "new-password"
							? t("newPasswordPlaceholder")
							: t("passwordPlaceholder")
					}
					autoComplete={autoComplete}
					required
					minLength={minLength}
					maxLength={maxLength}
					value={value}
					onChange={(event) => onChange(event.target.value)}
					disabled={disabled}
					autoFocus={autoFocus}
				/>
				<button
					type="button"
					className="allauth-password-toggle"
					aria-label={visible ? t("hidePassword") : t("showPassword")}
					aria-controls={id}
					aria-pressed={visible}
					disabled={disabled}
					onClick={() => setVisible(!visible)}
				>
					{visible ? (
						<EyeOff size={18} aria-hidden="true" />
					) : (
						<Eye size={18} aria-hidden="true" />
					)}
				</button>
			</div>
		</Field>
	);
}

const appleIcon =
	"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAB4AAAAeCAYAAAA7MK6iAAAAAXNSR0IArs4c6QAAAS9JREFUSIntls1txCAQhd9uCjC+5UgJlOAucqWTcPXRFdglpAOmA3srMFdOzFZALptNZEU2bPwjRfskJCQYvpkBBoBvGQA9gLhR6wG8Y6JhQ+BvDuDlFunb1JMN9QrgBOwb7T3q062zu85HQFcDCyH2BSul0Pc9tNYP2T98SIgoMnOUUmbb/iliZkZVVXDOZdtmgY0xCCEghIC2bTGOI6y1iDHCWgulVBY8KTXGmLgkrXVOutMmMvMslIi22eOiKGbHiSh1KQArFhApZbZNUmqcc7OpDiFEpdT6e9x13eLhCiGsD5ZSLoK7rlsfjIUrxcxRCJG81tdHIElEhLIs4b1HXddomgbX6xXee2itsyrY8z1+gv8n+HIA93IG8HEA+M7c81M/TL0wGzsw4EeV/AQHmzI1JYvVXQAAAABJRU5ErkJggg==";
function AppleButton({
	busy,
	onClick,
}: {
	busy: boolean;
	onClick: () => void;
}) {
	const { t } = useAllAuthLocalization();

	return (
		<button
			type="button"
			className="allauth-secondary allauth-social-button allauth-apple-button"
			disabled={busy}
			onClick={onClick}
		>
			<img src={appleIcon} alt="" width={18} height={18} aria-hidden="true" />
			<span>{t("apple")}</span>
		</button>
	);
}

function MicrosoftButton({
	busy,
	onClick,
}: {
	busy: boolean;
	onClick: () => void;
}) {
	const { t } = useAllAuthLocalization();

	return (
		<button
			type="button"
			className="allauth-secondary allauth-social-button allauth-microsoft-button"
			disabled={busy}
			onClick={onClick}
		>
			<svg
				viewBox="0 0 21 21"
				width={18}
				height={18}
				aria-hidden="true"
				focusable="false"
			>
				<path fill="#f25022" d="M0 0h10v10H0z" />
				<path fill="#7fba00" d="M11 0h10v10H11z" />
				<path fill="#00a4ef" d="M0 11h10v10H0z" />
				<path fill="#ffb900" d="M11 11h10v10H11z" />
			</svg>
			<span>{t("microsoft")}</span>
		</button>
	);
}

function GoogleButton({
	busy,
	connecting,
	onClick,
}: {
	busy: boolean;
	connecting: boolean;
	onClick: () => void;
}) {
	const { t } = useAllAuthLocalization();

	return (
		<button
			type="button"
			className="allauth-secondary allauth-social-button"
			disabled={busy}
			onClick={onClick}
		>
			<img src={googleIcon} alt="" width={18} height={18} aria-hidden="true" />
			<span>{connecting ? t("connecting") : t("google")}</span>
		</button>
	);
}

function TwoFactorChallenge({
	afterSignInUrl,
	logo,
}: {
	afterSignInUrl: string;
	logo?: ReactNode;
}) {
	const { t, errorText } = useAllAuthLocalization();

	const { client, challengeMethods, setChallenge, basePath, signInUrl } =
		useAllAuth();
	const broker =
		typeof window !== "undefined" &&
		new URLSearchParams(window.location.search).get("challenge") ===
			"broker-two-factor";
	const id = useId();
	const [backup, setBackup] = useState(false);
	const [code, setCode] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const totpAvailable =
		!challengeMethods?.length || challengeMethods.includes("totp");
	async function verify(event: FormEvent) {
		event.preventDefault();
		setBusy(true);
		setError("");
		try {
			if (broker) {
				const response = await fetch(`${basePath}/broker-two-factor/verify`, {
					method: "POST",
					credentials: "same-origin",
					cache: "no-store",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({
						code: code.trim(),
						method: backup ? "backup" : "totp",
					}),
				});
				const result: { url?: string; error?: string } = await response.json();
				if (!response.ok || !result.url)
					throw new Error(
						typeof result.error === "string"
							? result.error
							: t("verificationFailed"),
					);
				window.location.assign(result.url);
				return;
			}
			const response = backup
				? await client.twoFactor.verifyBackupCode({
						code: code.trim(),
						trustDevice: false,
					})
				: await client.twoFactor.verifyTotp({
						code: code.trim(),
						trustDevice: false,
					});
			if (response.error) throw response.error;
			setCode("");
			setChallenge(false);
			if (response.data?.sessionTaskRedirect) return;
			window.location.assign(appPath(afterSignInUrl));
		} catch (error) {
			setError(errorText(error, authError(error)));
		} finally {
			setBusy(false);
		}
	}
	return (
		<>
			<AuthHeader
				logo={logo}
				defaultTitle={t("verifySignInTitle")}
				defaultSubtitle={backup ? t("backupHelp") : t("authenticatorHelp")}
			/>
			<div className="allauth-auth-body">
				<Notice message={error} error />
				{totpAvailable || backup ? (
					<form className="allauth-auth-form" onSubmit={verify}>
						<Field
							label={backup ? t("backupCode") : t("authenticationCode")}
							id={id}
						>
							<input
								id={id}
								value={code}
								onChange={(event) => setCode(event.target.value)}
								required
								autoComplete="one-time-code"
								inputMode={backup ? "text" : "numeric"}
								maxLength={backup ? 128 : 8}
								pattern={backup ? undefined : "[0-9]{6,8}"}
								disabled={busy}
							/>
						</Field>
						<button type="submit" className="allauth-primary" disabled={busy}>
							{busy ? t("verifying") : t("verify")}
							<ArrowRight size={16} aria-hidden="true" />
						</button>
					</form>
				) : (
					<Notice message={t("backupRequired")} />
				)}
				<button
					type="button"
					className="allauth-back-button"
					disabled={busy}
					onClick={() => {
						setBackup(!backup);
						setCode("");
						setError("");
					}}
				>
					{backup ? t("useAuthenticator") : t("useBackup")}
				</button>
				{broker && (
					<a className="allauth-back-button" href={signInUrl}>
						{t("restartSignIn")}
					</a>
				)}
			</div>
			<AuthFooter />
		</>
	);
}

/** Additional application authentication methods. All are off until explicitly requested. */
export type AllAuthSignInMethods = {
	/** Accept usernames alongside email addresses for password sign-in and registration. */
	username?: boolean;
	/** Offer a six-digit code sent by the configured project email service. */
	emailOtp?: boolean;
	/** Offer an email link returning to the registered home or account page. */
	magicLink?: boolean;
	/** Offer enterprise OIDC on the primary application's standard proxy. */
	enterpriseSSO?: boolean;
};

type Alternative = "emailOtp" | "magicLink" | "enterpriseSSO";

function useSignInAlternatives(
	options: AllAuthSignInMethods,
	disabled: boolean,
) {
	const { t } = useAllAuthLocalization();

	const { capabilities, basePath } = useAllAuth();
	const [selected, choose] = useState<Alternative | null>(null);
	const methods: Alternative[] = [];
	if (options.emailOtp) methods.push("emailOtp");
	if (basePath === "/api/allauth") {
		if (options.magicLink) methods.push("magicLink");
		if (options.enterpriseSSO && capabilities?.enterpriseSSO)
			methods.push("enterpriseSSO");
	}
	return {
		active: selected && methods.includes(selected) ? selected : null,
		clear: () => choose(null),
		buttons: methods.map((method) => (
			<button
				key={method}
				type="button"
				className="allauth-secondary"
				disabled={disabled}
				onClick={() => choose(method)}
			>
				{t(method)}
			</button>
		)),
	};
}

function AlternativeSignIn({
	method,
	targetPath,
	signUp = false,
	cancel,
}: {
	method: Alternative;
	targetPath: string;
	signUp?: boolean;
	cancel: () => void;
}) {
	const { t, errorText } = useAllAuthLocalization();

	const { client } = useAllAuth();
	const id = useId();
	const [email, setEmail] = useState("");
	const [otp, setOtp] = useState("");
	const [sent, setSent] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [cooldown, setCooldown] = useState(false);
	const pending = useRef<AbortController | null>(null);
	const link = method === "magicLink";
	const sso = method === "enterpriseSSO";
	useEffect(() => () => pending.current?.abort(), [client, targetPath]);
	useEffect(() => {
		if (!cooldown) return;
		const timer = setTimeout(() => setCooldown(false), 60_000);
		return () => clearTimeout(timer);
	}, [cooldown]);

	async function submit(resend = false) {
		if (busy || (resend && cooldown)) return;
		const controller = new AbortController();
		pending.current = controller;
		const fetchOptions = { signal: controller.signal };
		const address = email.trim();
		const origin = window.location.origin;
		setBusy(true);
		setError("");
		try {
			if (sso) {
				const result = await client.signIn.sso({
					email: address,
					callbackURL: appCallback(targetPath, origin),
					...(signUp && { requestSignUp: true }),
					fetchOptions,
				});
				if (result.error?.code === "PROVIDER_NOT_FOUND")
					throw new Error(t("enterpriseMissing"));
				if (result.error) throw result.error;
				if (!result.data?.redirect || !result.data.url)
					throw new Error(t("enterpriseFailed"));
				return;
			}
			if (!sent || resend) {
				if (link) {
					// Project email links have an exact callback list. Never forward
					// arbitrary query strings, fragments or invitation parameters.
					const result = await client.signIn.magicLink({
						email: address,
						callbackURL: appCallback(
							targetPath === "/" ? "/" : "/account",
							origin,
						),
						errorCallbackURL: appCallback("/sign-in", origin),
						fetchOptions,
					});
					if (result.error) throw result.error;
					if (!result.data?.status) throw new Error(t("linkFailed"));
				} else {
					const result = await client.emailOtp.sendVerificationOtp({
						email: address,
						type: "sign-in",
						fetchOptions,
					});
					if (result.error) throw result.error;
					if (!result.data?.success) throw new Error(t("emailCodeFailed"));
				}
				if (!controller.signal.aborted) {
					setSent(true);
					setOtp("");
					setCooldown(true);
				}
				return;
			}
			const result = await client.signIn.emailOtp({
				email: address,
				otp: otp.trim(),
				fetchOptions,
			});
			if (result.error) throw result.error;
			if (
				controller.signal.aborted ||
				result.data?.sessionTaskRedirect ||
				result.data?.twoFactorRedirect ||
				result.data?.redirect
			)
				return;
			if (!result.data?.user?.id) throw new Error(t("signInFailed"));
			window.location.assign(targetPath);
		} catch (cause) {
			if (!controller.signal.aborted)
				setError(errorText(cause, authError(cause)));
		} finally {
			if (pending.current === controller) {
				pending.current = null;
				setBusy(false);
			}
		}
	}

	return (
		<>
			<Notice message={error} error />
			{sent && <Notice message={link ? t("linkSent") : t("emailCodeSent")} />}
			{(!sent || !link) && (
				<form
					className="allauth-auth-form"
					onSubmit={(event) => {
						event.preventDefault();
						if (event.currentTarget.reportValidity()) void submit();
					}}
				>
					{sent ? (
						<Field label={t("emailCode")} id={id}>
							<input
								key="code"
								id={id}
								autoComplete="one-time-code"
								inputMode="numeric"
								pattern="[0-9]{6}"
								maxLength={6}
								required
								value={otp}
								disabled={busy}
								onChange={(event) => setOtp(event.target.value)}
							/>
						</Field>
					) : (
						<Field label={sso ? t("workEmail") : t("email")} id={id}>
							<input
								key="email"
								id={id}
								type="email"
								autoComplete="email"
								maxLength={320}
								required
								value={email}
								disabled={busy}
								onChange={(event) => setEmail(event.target.value)}
							/>
						</Field>
					)}
					<button className="allauth-primary" type="submit" disabled={busy}>
						{busy
							? t("pleaseWait")
							: sent
								? t("verifyCode")
								: sso
									? t("continue")
									: link
										? t("sendLink")
										: t("sendCode")}
					</button>
				</form>
			)}
			{sent && (
				<button
					type="button"
					className="allauth-secondary"
					disabled={busy || cooldown}
					onClick={() => void submit(true)}
				>
					{link ? t("resendLink") : t("resendCode")}
				</button>
			)}
			<button
				type="button"
				className="allauth-back-button"
				disabled={busy}
				onClick={cancel}
			>
				{t("anotherMethod")}
			</button>
		</>
	);
}

/** Sign-in appearance and optional passkey sign-in. */
export type SignInProps = AuthAppearance &
	AllAuthSignInMethods & {
		/** Offer passkey sign-in for an application that has enabled it. */
		passkeySignIn?: boolean;
	};

/** Inline email-first password sign-in, configured social providers, and native MFA challenges. */
export function SignIn({
	className = "",
	style,
	afterSignInUrl: target,
	signUpUrl,
	forgotPasswordUrl,
	title,
	subtitle,
	logo,
	passkeySignIn = false,
	username = false,
	...methods
}: SignInProps) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const context = useAllAuth();
	const { client, capabilities, challenge, branding, publicBranding } = context;
	const { targetPath, intent } = useAuthReturnTo(
		target,
		context.afterSignInUrl,
		context.basePath,
	);
	const id = useId();
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [passwordStep, setPasswordStep] = useState(false);
	const [busy, setBusy] = useState(false);
	const [connecting, setConnecting] = useState(false);
	const [error, setError] = useState("");
	const passkeyAttempt = useRef<AbortController | null>(null);
	const alternatives = useSignInAlternatives(methods, busy);
	const name = branding?.name?.trim();
	useEffect(() => () => passkeyAttempt.current?.abort(), [client, targetPath]);
	function finishSignIn(data: unknown) {
		if (
			data &&
			typeof data === "object" &&
			(("sessionTaskRedirect" in data && data.sessionTaskRedirect) ||
				("twoFactorRedirect" in data && data.twoFactorRedirect) ||
				("redirect" in data &&
					data.redirect === true &&
					"url" in data &&
					data.url))
		)
			return;
		window.location.assign(targetPath);
	}
	async function signIn(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (!event.currentTarget.reportValidity()) return;
		setError("");
		if (!passwordStep) {
			setEmail(email.trim());
			setPasswordStep(true);
			return;
		}
		setBusy(true);
		try {
			const callbackURL = appCallback(targetPath, window.location.origin);
			const response =
				username && !email.includes("@")
					? await client.signIn.username({
							username: email.trim(),
							password,
							callbackURL,
						})
					: await client.signIn.email({
							email: email.trim(),
							password,
							callbackURL,
						});
			if (response.error) throw response.error;
			setPassword("");
			finishSignIn(response.data);
		} catch (error) {
			if (
				error &&
				typeof error === "object" &&
				"code" in error &&
				error.code === "PASSWORD_RESET_REQUIRED"
			) {
				setPassword("");
				setError(errorText(error, t("resetRequired")));
			} else setError(errorText(error, authError(error)));
		} finally {
			setBusy(false);
		}
	}
	async function signInWithPasskey() {
		if (passkeyAttempt.current && !passkeyAttempt.current.signal.aborted)
			return;
		const controller = new AbortController();
		passkeyAttempt.current = controller;
		setBusy(true);
		setError("");
		try {
			const response = await client.signIn.passkey({
				fetchOptions: { signal: controller.signal },
			});
			if (controller.signal.aborted) return;
			if (response.error) throw response.error;
			if (!response.data) throw new Error(t("passkeyFailed"));
			finishSignIn(response.data);
		} catch (error) {
			if (!controller.signal.aborted)
				setError(errorText(error, authError(error)));
		} finally {
			if (passkeyAttempt.current === controller) {
				passkeyAttempt.current = null;
				setBusy(false);
			}
		}
	}
	const [popup, setPopup] = useState(false);
	async function social(
		provider: "google" | "apple" | "microsoft" | "allauth_oidc",
	) {
		setBusy(true);
		setConnecting(true);
		setError("");
		try {
			if (popup && capabilities?.oauthPopup) {
				await signInWithPopup(
					client,
					{
						provider:
							provider === "google"
								? capabilities.googleProvider || "allauth"
								: provider,
						callbackURL: appCallback(targetPath, window.location.origin),
					},
					context.basePath,
				);
				return;
			}
			const response = await client.signIn.social({
				provider:
					provider === "google"
						? capabilities?.googleProvider || "allauth"
						: provider,
				callbackURL: appCallback(targetPath, window.location.origin),
			});
			if (response.error) throw response.error;
		} catch (error) {
			setError(errorText(error, authError(error)));
			setBusy(false);
			setConnecting(false);
		}
	}
	return (
		<section
			{...attributes}
			className={`allauth allauth-card allauth-auth-card ${className}`}
			style={authCardStyle(style, publicBranding)}
			aria-label={t("signIn")}
		>
			{context.sessionTask ? (
				<SessionTasks afterSignInUrl={targetPath} />
			) : challenge ? (
				<TwoFactorChallenge afterSignInUrl={targetPath} logo={logo} />
			) : (
				<>
					<AuthHeader
						title={title}
						subtitle={subtitle}
						logo={logo}
						defaultTitle={name ? t("signInTo", { name }) : t("signIn")}
						defaultSubtitle={passwordStep ? t("passwordStep") : t("welcome")}
					/>
					<div className="allauth-auth-body">
						{!alternatives.active && <Notice message={error} error />}
						{!capabilities ? (
							<ConfigState />
						) : alternatives.active ? (
							<AlternativeSignIn
								key={alternatives.active}
								method={alternatives.active}
								targetPath={targetPath}
								cancel={() => {
									setError("");
									alternatives.clear();
								}}
							/>
						) : (
							<>
								{!passwordStep && alternatives.buttons}
								{capabilities.oauthPopup &&
									(capabilities.oidcLabel ||
										capabilities.apple ||
										capabilities.google ||
										capabilities.microsoft) &&
									!passwordStep && (
										<label>
											<input
												type="checkbox"
												checked={popup}
												disabled={busy}
												onChange={(event) => setPopup(event.target.checked)}
											/>{" "}
											{t("openPopup")}
										</label>
									)}
								{capabilities.oidcLabel && !passwordStep && (
									<button
										type="button"
										className="allauth-secondary allauth-social-button"
										disabled={busy}
										onClick={() => void social("allauth_oidc")}
									>
										{t("continueWith", { name: capabilities.oidcLabel })}
									</button>
								)}
								{capabilities.apple && !passwordStep && (
									<AppleButton
										busy={busy}
										onClick={() => void social("apple")}
									/>
								)}
								{capabilities.google && !passwordStep && (
									<GoogleButton
										busy={busy}
										connecting={connecting}
										onClick={() => void social("google")}
									/>
								)}
								{capabilities.microsoft && !passwordStep && (
									<MicrosoftButton
										busy={busy}
										onClick={() => void social("microsoft")}
									/>
								)}
								{capabilities.sms &&
									!capabilities.smsSecondFactor &&
									!passwordStep && (
										<PhoneSignIn
											basePath={context.basePath}
											complete={(result) => {
												if (result.sessionTaskRedirect)
													context.setSessionTask(true);
												else if (result.twoFactorRedirect)
													context.setChallenge(true, result.twoFactorMethods);
												else finishSignIn(result);
											}}
										/>
									)}
								{passkeySignIn && !passwordStep && (
									<button
										type="button"
										className="allauth-secondary"
										disabled={busy}
										onClick={() => void signInWithPasskey()}
									>
										<KeyRound size={16} aria-hidden="true" />
										{t("passkey")}
									</button>
								)}
								{(capabilities.oidcLabel ||
									capabilities.google ||
									capabilities.apple ||
									capabilities.microsoft ||
									passkeySignIn) &&
									capabilities.emailPassword &&
									!passwordStep && (
										<div className="allauth-divider">
											<span>{t("or")}</span>
										</div>
									)}
								{capabilities.emailPassword && (
									<form className="allauth-auth-form" onSubmit={signIn}>
										{passwordStep ? (
											<>
												<div className="allauth-email-summary">
													<span>{email}</span>
													<button
														type="button"
														className="allauth-back-button"
														disabled={busy}
														onClick={() => {
															setPasswordStep(false);
															setPassword("");
															setError("");
														}}
													>
														<ChevronLeft size={16} aria-hidden="true" />
														{username
															? t("changeIdentifier")
															: t("changeEmail")}
													</button>
												</div>
												<input
													type="hidden"
													name="username"
													autoComplete="username"
													value={email}
												/>
												<PasswordField
													id={`${id}-password`}
													value={password}
													onChange={setPassword}
													autoComplete="current-password"
													disabled={busy}
													autoFocus
												/>
												{forgotPasswordUrl && (
													<a
														className="allauth-forgot-password"
														href={withAuthReturnTo(forgotPasswordUrl, intent)}
													>
														{t("forgotPassword")}
													</a>
												)}
											</>
										) : (
											<Field
												label={username ? t("identifier") : t("email")}
												id={`${id}-email`}
											>
												<input
													id={`${id}-email`}
													name="username"
													type={username ? "text" : "email"}
													placeholder={
														username
															? t("identifierPlaceholder")
															: t("emailPlaceholder")
													}
													autoComplete="username"
													required
													value={email}
													onChange={(event) => setEmail(event.target.value)}
													disabled={busy}
												/>
											</Field>
										)}
										<button
											type="submit"
											className="allauth-primary"
											disabled={busy}
										>
											{busy ? t("signingIn") : t("continue")}
											<ArrowRight size={16} aria-hidden="true" />
										</button>
									</form>
								)}
								{!alternatives.buttons.length &&
									!capabilities.emailPassword &&
									!capabilities.google &&
									!capabilities.apple &&
									!capabilities.microsoft &&
									!capabilities.oidcLabel &&
									(!capabilities.sms || capabilities.smsSecondFactor) &&
									!passkeySignIn && <Notice message={t("noSignIn")} />}
							</>
						)}
					</div>
					<AuthFooter>
						{signUpUrl && capabilities?.signUpEnabled !== false && (
							<p>
								{t("noAccount")}{" "}
								<a href={withAuthReturnTo(signUpUrl, intent)}>{t("signUp")}</a>
							</p>
						)}
					</AuthFooter>
				</>
			)}
		</section>
	);
}

/** Signup appearance and optional navigation while email verification is pending. */
export type SignUpProps = AuthAppearance &
	AllAuthSignInMethods & {
		/** Local check-email page used after successful email signup without a session. */
		checkEmailUrl?: string;
	};

/** Apply the current project's registration settings before offering any new-account method. */
export function SignUp(props: SignUpProps) {
	const { t, attributes } = useAllAuthLocalization();

	const { capabilities, basePath, sessionTask, afterSignUpUrl } = useAllAuth();
	const { targetPath } = useAuthReturnTo(
		props.afterSignUpUrl,
		afterSignUpUrl,
		basePath,
	);
	if (sessionTask)
		return (
			<section
				{...attributes}
				className={`allauth allauth-card allauth-auth-card ${props.className ?? ""}`}
				style={props.style}
			>
				<SessionTasks afterSignInUrl={targetPath} />
			</section>
		);
	if (
		capabilities?.registration === undefined ||
		capabilities.signUpEnabled === false
	)
		return <SignUpForm {...props} />;
	let settings: AllAuthRegistration;
	try {
		settings = publicRegistration(capabilities.registration);
	} catch {
		return <Notice message={t("registrationUnavailable")} error />;
	}
	return (
		<Registration
			key={JSON.stringify([basePath, settings])}
			settings={settings}
			form={props}
		/>
	);
}

function Registration({
	settings,
	form,
}: {
	settings: AllAuthRegistration;
	form: SignUpProps;
}) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const {
		client,
		capabilities,
		basePath,
		publicBranding,
		signInUrl,
		afterSignUpUrl,
	} = useAllAuth();
	const { intent } = useAuthReturnTo(
		form.afterSignUpUrl,
		afterSignUpUrl,
		basePath,
	);
	const [waiting, setWaiting] = useState(settings.mode === "waitlist");
	const [received, setReceived] = useState(false);
	const [checked, setChecked] = useState(false);
	const [accepted, setAccepted] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const id = useId();
	const active = useRef<AbortController | null>(null);
	useEffect(() => () => active.current?.abort(), []);
	const bot = useRegistrationChallenge(
		basePath,
		waiting && !received && capabilities?.botChallenge === true,
	);
	const terms = settings.terms;
	if (!waiting && (!terms || accepted)) return <SignUpForm {...form} />;
	const heading = waiting ? t("waitlist") : t("reviewTerms");
	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (active.current || !event.currentTarget.reportValidity()) return;
		if (waiting ? received || bot.blocked : !checked || !terms) return;
		const controller = new AbortController();
		active.current = controller;
		const { signal } = controller;
		setError("");
		setBusy(true);
		try {
			if (waiting) {
				const email = String(
					new FormData(event.currentTarget).get("email") ?? "",
				).trim();
				const result = await client.registration.request(
					{ email },
					{ ...bot.fetchOptions, signal },
				);
				if (result.error) throw result.error;
				if (result.data?.received !== true) throw new Error(t("retryRequest"));
				if (!signal.aborted) setReceived(true);
			} else if (terms) {
				const result = await client.registration.accept(
					{ accepted: true, ...terms },
					{ signal },
				);
				if (result.error) throw result.error;
				if (result.data?.accepted !== true) throw new Error(t("refreshTerms"));
				if (!signal.aborted) setAccepted(true);
			}
		} catch (reason) {
			if (!signal.aborted) setError(errorText(reason, authError(reason)));
		} finally {
			if (!signal.aborted) {
				if (waiting) bot.reset();
				active.current = null;
				setBusy(false);
			}
		}
	}
	return (
		<section
			{...attributes}
			className={`allauth allauth-card allauth-auth-card ${form.className ?? ""}`}
			style={authCardStyle(form.style, publicBranding)}
			aria-label={heading}
		>
			<AuthHeader
				logo={form.logo}
				defaultTitle={heading}
				defaultSubtitle={waiting ? t("waitlistHelp") : t("termsHelp")}
			/>
			<div className="allauth-auth-body">
				<Notice message={error} error />
				{waiting ? (
					<>
						{received ? (
							<Notice message={t("requestReceived")} />
						) : (
							<form className="allauth-auth-form" onSubmit={submit}>
								<Field label={t("email")} id={id}>
									<input
										id={id}
										name="email"
										type="email"
										maxLength={320}
										autoComplete="email"
										required
										disabled={busy}
									/>
								</Field>
								{bot.field}
								<button
									type="submit"
									className="allauth-primary"
									disabled={busy || bot.blocked}
								>
									{t("requestAccess")}
								</button>
							</form>
						)}
						<button
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() => {
								setError("");
								setWaiting(false);
							}}
						>
							{t("alreadyInvited")}
						</button>
					</>
				) : (
					terms && (
						<form className="allauth-auth-form" onSubmit={submit}>
							<label>
								<input
									type="checkbox"
									checked={checked}
									disabled={busy}
									required
									onChange={(event) => setChecked(event.target.checked)}
								/>{" "}
								{t("acceptTerms")}{" "}
								<a href={terms.url} target="_blank" rel="noopener noreferrer">
									{t("terms")}
								</a>{" "}
								{t("termsVersion", { version: terms.version })}
							</label>
							<button
								type="submit"
								className="allauth-primary"
								disabled={busy || !checked}
							>
								{t("continue")}
							</button>
						</form>
					)
				)}
			</div>
			<AuthFooter>
				<p>
					{t("hasAccount")}{" "}
					<a href={withAuthReturnTo(form.signInUrl ?? signInUrl, intent)}>
						{t("signIn")}
					</a>
				</p>
			</AuthFooter>
		</section>
	);
}

function SignUpForm({
	className = "",
	style,
	afterSignUpUrl: target,
	checkEmailUrl,
	signInUrl: signInPath,
	title,
	subtitle,
	logo,
	username = false,
	...methods
}: SignUpProps) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const context = useAllAuth();
	const { client, capabilities, branding, publicBranding } = context;
	const [phoneOpen, setPhoneOpen] = useState(false);
	const bot = useRegistrationChallenge(
		context.basePath,
		capabilities?.botChallenge === true,
	);
	const passwordPolicy = capabilities?.passwordPolicy ?? defaultPasswordPolicy;
	const { targetPath, intent } = useAuthReturnTo(
		target,
		context.afterSignUpUrl,
		context.basePath,
	);
	const checkEmailPath =
		checkEmailUrl === undefined
			? undefined
			: withAuthReturnTo(checkEmailUrl, intent);
	const id = useId();
	const [firstName, setFirstName] = useState("");
	const [lastName, setLastName] = useState("");
	const [handle, setHandle] = useState("");
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [busy, setBusy] = useState(false);
	const [connecting, setConnecting] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const alternatives = useSignInAlternatives(methods, busy);
	const name = branding?.name?.trim();
	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (!event.currentTarget.reportValidity()) return;
		setError("");
		if (bot.blocked) return;
		if (!firstName.trim()) {
			setError(t("firstNameRequired"));
			return;
		}
		const desired = username ? handle.trim() : "";
		if (desired && !/^[a-zA-Z0-9_.]{3,30}$/.test(desired)) {
			setError(t("usernameInvalid"));
			return;
		}
		const fullName = [firstName.trim(), lastName.trim()]
			.filter(Boolean)
			.join(" ");
		if (fullName.length > 200) {
			setError(t("fullNameTooLong"));
			return;
		}
		const invalidPassword = passwordPolicyError(password, passwordPolicy, t);
		if (invalidPassword) {
			setError(invalidPassword);
			return;
		}
		setBusy(true);
		setMessage("");
		try {
			const response = await client.signUp.email({
				...(bot.fetchOptions && { fetchOptions: bot.fetchOptions }),
				...(desired && { username: desired }),
				name: fullName,
				email: email.trim(),
				password,
				callbackURL: appCallback(targetPath, window.location.origin),
			});
			if (response.error) throw response.error;
			setPassword("");
			if (response.data?.sessionTaskRedirect) return;
			const session = await client.getSession();
			if (session.error) throw session.error;
			if (session.data) window.location.assign(targetPath);
			else if (capabilities?.emailVerificationRequired === false)
				window.location.assign(
					withAuthReturnTo(signInPath ?? context.signInUrl, intent),
				);
			else {
				setMessage(t("verifyEmailSent"));
				if (checkEmailPath) window.location.assign(checkEmailPath);
			}
		} catch (error) {
			bot.reset();
			setError(errorText(error, authError(error)));
		} finally {
			setBusy(false);
		}
	}
	const [popup, setPopup] = useState(false);
	async function social(
		provider: "google" | "apple" | "microsoft" | "allauth_oidc",
	) {
		setBusy(true);
		setConnecting(true);
		setError("");
		try {
			if (popup && capabilities?.oauthPopup) {
				await signInWithPopup(
					client,
					{
						provider:
							provider === "google"
								? capabilities.googleProvider || "allauth"
								: provider,
						callbackURL: appCallback(targetPath, window.location.origin),
					},
					context.basePath,
				);
				return;
			}
			const response = await client.signIn.social({
				provider:
					provider === "google"
						? capabilities?.googleProvider || "allauth"
						: provider,
				callbackURL: appCallback(targetPath, window.location.origin),
				newUserCallbackURL: appCallback(targetPath, window.location.origin),
			});
			if (response.error) throw response.error;
		} catch (error) {
			setError(errorText(error, authError(error)));
			setBusy(false);
			setConnecting(false);
		}
	}
	if (context.challenge && alternatives.active) {
		return (
			<section
				{...attributes}
				className={`allauth allauth-card allauth-auth-card ${className}`}
				style={authCardStyle(style, publicBranding)}
				aria-label={t("verifySignIn")}
			>
				<TwoFactorChallenge afterSignInUrl={targetPath} logo={logo} />
			</section>
		);
	}
	return (
		<section
			{...attributes}
			className={`allauth allauth-card allauth-auth-card ${className}`}
			style={authCardStyle(style, publicBranding)}
			aria-label={message ? t("checkEmail") : t("createAnAccount")}
		>
			<AuthHeader
				title={message ? t("checkEmail") : title}
				subtitle={message ? t("verifyAddress") : subtitle}
				logo={logo}
				defaultTitle={name ? t("signUpTo", { name }) : t("createYourAccount")}
				defaultSubtitle={t("welcomeSignUp")}
			/>
			<div className="allauth-auth-body">
				{!alternatives.active && <Notice message={error} error />}
				<Notice message={message} />
				{capabilities?.phoneSignUp &&
					capabilities.signUpEnabled !== false &&
					!message &&
					!alternatives.active && (
						<PhoneSignUp
							key={context.basePath}
							basePath={context.basePath}
							disabled={busy}
							onOpen={() => {
								setError("");
								setPassword("");
								bot.reset();
								setPhoneOpen(true);
							}}
							cancel={() => setPhoneOpen(false)}
							complete={(result) => {
								if (result.sessionTaskRedirect) context.setSessionTask(true);
								else window.location.assign(targetPath);
							}}
						/>
					)}
				{phoneOpen &&
				capabilities?.phoneSignUp &&
				capabilities.signUpEnabled !== false ? null : !capabilities ? (
					<ConfigState />
				) : capabilities.signUpEnabled === false ? (
					<Notice message={t("noSignUp")} />
				) : alternatives.active ? (
					<AlternativeSignIn
						key={alternatives.active}
						method={alternatives.active}
						targetPath={targetPath}
						signUp
						cancel={() => {
							setError("");
							alternatives.clear();
						}}
					/>
				) : (
					<>
						{!message &&
							capabilities.registration &&
							capabilities.registration.mode !== "open" && (
								<Notice message={t("approvedEmail")} />
							)}
						{!message && alternatives.buttons}
						{capabilities.oauthPopup &&
							(capabilities.oidcLabel ||
								capabilities.apple ||
								capabilities.google ||
								capabilities.microsoft) &&
							!message && (
								<label>
									<input
										type="checkbox"
										checked={popup}
										disabled={busy}
										onChange={(event) => setPopup(event.target.checked)}
									/>{" "}
									{t("openPopup")}
								</label>
							)}
						{capabilities.oidcLabel && !message && (
							<button
								type="button"
								className="allauth-secondary allauth-social-button"
								disabled={busy}
								onClick={() => void social("allauth_oidc")}
							>
								{t("continueWith", { name: capabilities.oidcLabel })}
							</button>
						)}
						{capabilities.apple && !message && (
							<AppleButton busy={busy} onClick={() => void social("apple")} />
						)}
						{capabilities.google && !message && (
							<GoogleButton
								busy={busy}
								connecting={connecting}
								onClick={() => void social("google")}
							/>
						)}
						{capabilities.microsoft && !message && (
							<MicrosoftButton
								busy={busy}
								onClick={() => void social("microsoft")}
							/>
						)}
						{(capabilities.oidcLabel ||
							capabilities.google ||
							capabilities.apple ||
							capabilities.microsoft) &&
							capabilities.emailPassword &&
							!message && (
								<div className="allauth-divider">
									<span>{t("or")}</span>
								</div>
							)}
						{capabilities.emailPassword && !message && (
							<form className="allauth-auth-form" onSubmit={submit}>
								<div className="allauth-name-grid">
									<Field label={t("firstName")} id={`${id}-first-name`}>
										<input
											id={`${id}-first-name`}
											name="firstName"
											placeholder={t("firstName")}
											autoComplete="given-name"
											required
											maxLength={200}
											value={firstName}
											onChange={(event) => setFirstName(event.target.value)}
											disabled={busy}
										/>
									</Field>
									<Field label={t("lastNameOptional")} id={`${id}-last-name`}>
										<input
											id={`${id}-last-name`}
											name="lastName"
											placeholder={t("lastName")}
											autoComplete="family-name"
											maxLength={200}
											value={lastName}
											onChange={(event) => setLastName(event.target.value)}
											disabled={busy}
										/>
									</Field>
								</div>
								<Field label={t("email")} id={`${id}-email`}>
									<input
										id={`${id}-email`}
										name="email"
										type="email"
										placeholder={t("emailPlaceholder")}
										autoComplete="email"
										required
										value={email}
										onChange={(event) => setEmail(event.target.value)}
										disabled={busy}
									/>
								</Field>
								{username && (
									<Field label={t("usernameOptional")} id={`${id}-username`}>
										<input
											id={`${id}-username`}
											name="username"
											type="text"
											autoComplete="username"
											maxLength={30}
											value={handle}
											onChange={(event) => setHandle(event.target.value)}
											disabled={busy}
										/>
									</Field>
								)}
								<PasswordField
									id={`${id}-password`}
									value={password}
									onChange={setPassword}
									autoComplete="new-password"
									minLength={passwordPolicy.minLength}
									maxLength={passwordPolicy.maxLength}
									disabled={busy}
								/>
								<p className="allauth-muted">
									{passwordPolicyDescription(passwordPolicy, t)}
								</p>
								{bot.field}
								<button
									type="submit"
									className="allauth-primary"
									disabled={busy || bot.blocked}
								>
									{busy ? t("creatingAccount") : t("continue")}
									<ArrowRight size={16} aria-hidden="true" />
								</button>
							</form>
						)}
						{!alternatives.buttons.length &&
							!capabilities.emailPassword &&
							!capabilities.google &&
							!capabilities.apple &&
							!capabilities.microsoft &&
							!capabilities.oidcLabel && <Notice message={t("noSignUp")} />}
					</>
				)}
			</div>
			<AuthFooter>
				<p>
					{message ? t("alreadyVerified") : t("hasAccount")}{" "}
					<a href={withAuthReturnTo(signInPath ?? context.signInUrl, intent)}>
						{t("signIn")}
					</a>
				</p>
			</AuthFooter>
		</section>
	);
}

/** Switch verified browser accounts and reload the application unless the host refreshes its own data. */
export function AccountSwitcher({ onSwitched }: { onSwitched?: () => void }) {
	const { client } = useAllAuth();
	const session = client.useSession();
	if (!session.data?.user.emailVerified || session.data.user.isAnonymous)
		return null;
	return (
		<DeviceAccounts
			client={client}
			key={session.data.session.id}
			onSwitched={onSwitched}
		/>
	);
}

/** Show the current account and sign out without exposing session credentials. */
export function UserButton({
	className = "",
	style,
	signInUrl,
	profileUrl,
	afterSignOutUrl = "/",
	variant = "default",
	managementMode = "page",
	onProfileUpdated,
}: Appearance & {
	signInUrl?: string;
	profileUrl?: string;
	afterSignOutUrl?: string;
	variant?: "default" | "avatar";
	managementMode?: "page" | "modal";
	/** Refresh the consuming app after a native account profile update completes. */
	onProfileUpdated?: () => void | Promise<void>;
}) {
	const context = useAllAuth();
	const session = context.client.useSession();
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [profileOpen, setProfileOpen] = useState(false);
	async function signOut() {
		setBusy(true);
		setError("");
		try {
			const response = await context.client.signOut();
			if (response.error) throw response.error;
			window.location.assign(appPath(afterSignOutUrl));
		} catch (error) {
			setError(authError(error));
			setBusy(false);
		}
	}
	if (variant === "avatar" && session.data)
		return (
			<AvatarUserButton
				className={className}
				style={style}
				managementMode={managementMode}
				profileUrl={profileUrl}
				afterSignOutUrl={afterSignOutUrl}
				onProfileUpdated={onProfileUpdated}
			/>
		);
	return (
		<div className={`allauth ${className}`} style={style}>
			{session.isPending ? (
				<Loading />
			) : session.error ? (
				<Notice message={authError(session.error)} error />
			) : !session.data ? (
				<a
					className="allauth-link-button"
					href={appPath(signInUrl ?? context.signInUrl)}
				>
					Sign in
				</a>
			) : (
				<details className="allauth-user-menu">
					<summary>{session.data.user.name || session.data.user.email}</summary>
					<div className="allauth-menu-content">
						<p className="allauth-muted">{session.data.user.email}</p>
						{managementMode === "modal" ? (
							<button
								type="button"
								className="allauth-secondary"
								onClick={() => setProfileOpen(true)}
							>
								Manage account
							</button>
						) : (
							<a href={appPath(profileUrl ?? context.profileUrl)}>
								Manage account
							</a>
						)}
						<button
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() => void signOut()}
						>
							{busy ? "Signing out…" : "Sign out"}
						</button>
						<Notice message={error} error />
					</div>
				</details>
			)}
			<UserProfileModal
				open={profileOpen}
				onClose={() => setProfileOpen(false)}
				onUpdated={onProfileUpdated}
				className={className}
				style={style}
			/>
		</div>
	);
}

function deviceName(userAgent?: string): string {
	const agent = userAgent ?? "";
	const browser = /Edg(?:e|A|iOS)?\//.test(agent)
		? "Edge"
		: /(?:OPR|Opera)\//.test(agent)
			? "Opera"
			: /SamsungBrowser\//.test(agent)
				? "Samsung Internet"
				: /(?:Chrome|CriOS)\//.test(agent)
					? "Chrome"
					: /(?:Firefox|FxiOS)\//.test(agent)
						? "Firefox"
						: /Safari\//.test(agent)
							? "Safari"
							: "";
	const system = /iPhone|iPad|iPod/.test(agent)
		? "iOS"
		: /Android/.test(agent)
			? "Android"
			: /CrOS/.test(agent)
				? "ChromeOS"
				: /Windows/.test(agent)
					? "Windows"
					: /Macintosh|Mac OS X/.test(agent)
						? "macOS"
						: /Linux/.test(agent)
							? "Linux"
							: "";
	return browser && system
		? `${browser} on ${system}`
		: browser || system || "Signed-in device";
}

function Sessions({ signInUrl }: { signInUrl: string }) {
	const { basePath, client } = useAllAuth();
	const [sessions, setSessions] = useState<SafeSession[]>([]);
	const [currentId, setCurrentId] = useState<string | undefined>();
	const [loading, setLoading] = useState(true);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [selected, setSelected] = useState<SafeSession | null>(null);
	const load = useCallback(
		async (signal?: AbortSignal) => {
			setLoading(true);
			setError("");
			try {
				const response = await fetch(`${basePath}/sdk/sessions`, {
					cache: "no-store",
					credentials: "same-origin",
					signal,
				});
				if (!response.ok)
					throw new Error("Your signed-in devices could not be loaded.");
				const data = safeSessionResponse(await response.json());
				if (!signal?.aborted) {
					setSessions(data.sessions);
					setCurrentId(data.currentSessionId);
				}
			} catch (error) {
				if (!signal?.aborted) setError(authError(error));
			} finally {
				if (!signal?.aborted) setLoading(false);
			}
		},
		[basePath],
	);
	useEffect(() => {
		const controller = new AbortController();
		void load(controller.signal);
		return () => controller.abort();
	}, [load]);
	async function revoke() {
		if (!selected) return;
		setBusy(true);
		setError("");
		try {
			const response = await fetch(`${basePath}/sdk/sessions/revoke`, {
				method: "POST",
				cache: "no-store",
				credentials: "same-origin",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ id: selected.id }),
			});
			const result: unknown = await response.json();
			if (
				!response.ok ||
				!result ||
				typeof result !== "object" ||
				!("success" in result) ||
				result.success !== true
			)
				throw new Error("This session could not be ended.");
			if (selected.id === currentId) {
				await client.getSession();
				window.location.assign(appPath(signInUrl));
				return;
			}
			setSelected(null);
			await load();
		} catch (error) {
			setError(authError(error));
		} finally {
			setBusy(false);
		}
	}
	return (
		<section className="allauth-stack allauth-profile-section allauth-sessions">
			<div className="allauth-row">
				<h3>Browser sessions</h3>
				<button
					type="button"
					className="allauth-secondary"
					disabled={loading || busy}
					onClick={() => void load()}
				>
					Refresh
				</button>
			</div>
			<p className="allauth-muted">
				Each sign-in creates a browser session. Different browsers, profiles or
				repeated sign-ins on the same computer can appear separately.
			</p>
			<Notice message={error} error />
			{loading ? (
				<Loading />
			) : sessions.length ? (
				<ul className="allauth-list allauth-device-list">
					{sessions.map((session) => (
						<li key={session.id}>
							<div>
								<div className="allauth-device-identity">
									<strong>{deviceName(session.userAgent)}</strong>
									<span className="allauth-badge">
										{session.id === currentId
											? "This browser session"
											: "Other sign-in"}
									</span>
								</div>
								<p className="allauth-muted">
									Signed in {new Date(session.createdAt).toLocaleString()}
								</p>
								<details className="allauth-device-details">
									<summary>Device details</summary>
									<p className="allauth-muted">
										{session.userAgent || "Device details unavailable"}
									</p>
									{session.ipAddress && (
										<p className="allauth-muted">
											IP address: {session.ipAddress}
										</p>
									)}
								</details>
							</div>
							<button
								type="button"
								className="allauth-secondary allauth-compact-button"
								disabled={busy}
								onClick={() => setSelected(session)}
							>
								End session
							</button>
						</li>
					))}
				</ul>
			) : (
				!error && <p className="allauth-muted">No active sessions.</p>
			)}
			{selected && (
				<div
					className="allauth-confirm"
					role="group"
					aria-label="Confirm ending session"
				>
					<p>
						{selected.id === currentId
							? "End this session and sign out?"
							: "End this device's session?"}
					</p>
					<div className="allauth-row">
						<button type="button" disabled={busy} onClick={() => void revoke()}>
							{busy ? "Ending…" : "End session"}
						</button>
						<button
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() => setSelected(null)}
						>
							Cancel
						</button>
					</div>
				</div>
			)}
		</section>
	);
}

function ProfileForms({
	user,
	section = "all",
	onUpdated,
}: {
	user: {
		name: string;
		email: string;
		emailVerified: boolean;
		image?: string | null;
	};
	section?: "all" | "profile" | "security";
	onUpdated?: () => void | Promise<void>;
}) {
	const { client, afterSignInUrl, capabilities } = useAllAuth();
	const passwordPolicy = capabilities?.passwordPolicy ?? defaultPasswordPolicy;
	const id = useId();
	const [name, setName] = useState(user.name);
	const [image, setImage] = useState(user.image || "");
	const [editing, setEditing] = useState(section === "all");
	const [currentPassword, setCurrentPassword] = useState("");
	const [newPassword, setNewPassword] = useState("");
	const [confirmPassword, setConfirmPassword] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const [avatarBusy, setAvatarBusy] = useState(false);
	async function run(
		action: () => Promise<{ error: unknown }>,
		success: string,
		profile = false,
	) {
		setBusy(true);
		setError("");
		setMessage("");
		try {
			const response = await action();
			if (response.error) throw response.error;
			setMessage(success);
			setCurrentPassword("");
			setNewPassword("");
			setConfirmPassword("");
			if (profile) {
				await client.getSession({ query: { disableCookieCache: true } });
				setEditing(false);
				await onUpdated?.();
			}
		} catch (cause) {
			setError(authError(cause));
		} finally {
			setBusy(false);
		}
	}
	return (
		<>
			<Notice message={error} error />
			<Notice message={message} />
			{section !== "security" && (
				<>
					{(section === "profile" || !editing) && (
						<div className="allauth-profile-summary">
							<div className="allauth-profile-row allauth-profile-identity-row">
								<div className="allauth-profile-identity">
									<Avatar name={user.name || user.email} image={user.image} />
									<div>
										<span className="allauth-profile-label">Profile</span>
										<strong>{user.name || user.email}</strong>
									</div>
								</div>
								<button
									className="allauth-text-button"
									type="button"
									onClick={() => setEditing((value) => !value)}
								>
									{editing ? "Cancel update" : "Update profile"}
								</button>
							</div>
							<div className="allauth-profile-row allauth-profile-email-row">
								<span className="allauth-profile-label">Email address</span>
								<div className="allauth-profile-email-value">
									{user.email}
									<span
										className={`allauth-badge${user.emailVerified ? " allauth-verified-badge" : ""}`}
									>
										{user.emailVerified && (
											<Check size={15} aria-hidden="true" />
										)}
										{user.emailVerified ? "Verified" : "Unverified"}
									</span>
								</div>
							</div>
						</div>
					)}
					{editing && (
						<form
							className="allauth-stack allauth-profile-edit"
							onSubmit={(event) => {
								event.preventDefault();
								if (image.trim() && !safeAvatar(image.trim())) {
									setError("Use a public HTTPS avatar URL, or leave it blank.");
									return;
								}
								void run(
									() =>
										client.updateUser({
											name: name.trim(),
											image: image.trim() || null,
										}),
									"Profile updated.",
									true,
								);
							}}
						>
							<h3>Update profile</h3>
							<AvatarUpload
								name={name || user.email}
								image={image}
								onChange={(value) => setImage(value || "")}
								disabled={busy}
								onBusyChange={setAvatarBusy}
							/>
							<Field label="Name" id={`${id}-name`}>
								<input
									id={`${id}-name`}
									required
									maxLength={200}
									autoComplete="name"
									value={name}
									onChange={(event) => setName(event.target.value)}
									disabled={busy || avatarBusy}
								/>
							</Field>
							<details className="allauth-avatar-advanced">
								<summary>Use an image URL</summary>
								<Field label="Avatar image URL (optional)" id={`${id}-image`}>
									<input
										id={`${id}-image`}
										type="url"
										maxLength={2048}
										placeholder="https://example.com/photo.jpg"
										value={image}
										onChange={(event) => setImage(event.target.value)}
										disabled={busy || avatarBusy}
									/>
								</Field>
							</details>
							{section === "all" && (
								<p>
									{user.email}{" "}
									<span className="allauth-badge">
										{user.emailVerified ? "Verified" : "Unverified"}
									</span>
								</p>
							)}
							<button type="submit" disabled={busy || avatarBusy}>
								{busy ? "Saving…" : "Save profile"}
							</button>
						</form>
					)}
					{!user.emailVerified && (
						<button
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() =>
								void run(
									() =>
										client.sendVerificationEmail({
											email: user.email,
											callbackURL: appCallback(
												afterSignInUrl,
												window.location.origin,
											),
										}),
									"Verification email requested. Check your inbox.",
								)
							}
						>
							Verify email address
						</button>
					)}
				</>
			)}
			{section !== "profile" && (
				<details className="allauth-security-detail">
					<summary>Password</summary>
					<form
						className="allauth-stack allauth-security-form"
						aria-label="Change password"
						onSubmit={(event) => {
							event.preventDefault();
							if (!capabilities) {
								setError(
									"Password rules are still loading. Try again shortly.",
								);
								return;
							}
							if (newPassword !== confirmPassword) {
								setError("New passwords must match.");
								return;
							}
							const invalidPassword = passwordPolicyError(
								newPassword,
								passwordPolicy,
							);
							if (invalidPassword) {
								setError(invalidPassword);
								return;
							}
							void run(
								() =>
									client.changePassword({
										currentPassword,
										newPassword,
										revokeOtherSessions: true,
									}),
								"Password changed. Other sessions have been ended.",
							);
						}}
					>
						<Field label="Current password" id={`${id}-current`}>
							<input
								id={`${id}-current`}
								type="password"
								required
								autoComplete="current-password"
								value={currentPassword}
								onChange={(event) => setCurrentPassword(event.target.value)}
								disabled={busy}
							/>
						</Field>
						<Field label="New password" id={`${id}-new`}>
							<input
								id={`${id}-new`}
								type="password"
								required
								minLength={passwordPolicy.minLength}
								maxLength={passwordPolicy.maxLength}
								autoComplete="new-password"
								value={newPassword}
								onChange={(event) => setNewPassword(event.target.value)}
								disabled={busy}
							/>
						</Field>
						<p className="allauth-muted">
							{passwordPolicyDescription(passwordPolicy)}
						</p>
						<Field label="Confirm new password" id={`${id}-confirm`}>
							<input
								id={`${id}-confirm`}
								type="password"
								required
								minLength={passwordPolicy.minLength}
								maxLength={passwordPolicy.maxLength}
								autoComplete="new-password"
								value={confirmPassword}
								onChange={(event) => setConfirmPassword(event.target.value)}
								disabled={busy}
							/>
						</Field>
						<button
							type="submit"
							className="allauth-compact-button"
							disabled={busy || !capabilities}
						>
							{busy ? "Saving…" : "Change password"}
						</button>
					</form>
				</details>
			)}
		</>
	);
}

function ConnectedAccounts() {
	const { client } = useAllAuth();
	const [accounts, setAccounts] = useState<
		{ id: string; providerId: string }[]
	>([]);
	const [loading, setLoading] = useState(true);
	const [error, setError] = useState("");
	useEffect(() => {
		let current = true;
		void client
			.listAccounts()
			.then((response) => {
				if (!current) return;
				if (response.error) setError(authError(response.error));
				else
					setAccounts(
						(response.data || []).map((account) => ({
							id: account.id,
							providerId: account.providerId,
						})),
					);
			})
			.catch((cause) => {
				if (current) setError(authError(cause));
			})
			.finally(() => {
				if (current) setLoading(false);
			});
		return () => {
			current = false;
		};
	}, [client]);
	return (
		<section className="allauth-profile-section allauth-connected-accounts">
			<h3>Connected accounts</h3>
			{loading ? (
				<Loading>Loading connected accounts…</Loading>
			) : error ? (
				<Notice message={error} error />
			) : accounts.length ? (
				<ul className="allauth-list allauth-connected-list">
					{accounts.map((account) => (
						<li key={account.id}>
							<span className="allauth-connected-provider">
								<span
									className={`allauth-provider-icon${account.providerId === "apple" ? " allauth-provider-apple" : ""}`}
								>
									{account.providerId === "google" ? (
										<img
											src={googleIcon}
											alt=""
											width={24}
											height={24}
											aria-hidden="true"
										/>
									) : account.providerId === "apple" ? (
										<img
											src={appleIcon}
											alt=""
											width={24}
											height={24}
											aria-hidden="true"
										/>
									) : (
										<KeyRound size={22} aria-hidden="true" />
									)}
								</span>
								<span>
									{account.providerId === "allauth"
										? "AllAuth"
										: account.providerId === "credential"
											? "Password"
											: account.providerId.charAt(0).toUpperCase() +
												account.providerId.slice(1)}
								</span>
							</span>
							<span className="allauth-connected-status">
								<Check size={15} aria-hidden="true" />
								Connected
							</span>
						</li>
					))}
				</ul>
			) : (
				<p className="allauth-muted">No connected accounts.</p>
			)}
		</section>
	);
}

/** Profile, verification and native security controls; defaults retain the full account page. */
export function UserProfile({
	className = "",
	style,
	signInUrl,
	section = "all",
	embedded = false,
	onUpdated,
}: Appearance & {
	signInUrl?: string;
	section?: "all" | "profile" | "security";
	embedded?: boolean;
	onUpdated?: () => void | Promise<void>;
}) {
	const context = useAllAuth();
	const session = context.client.useSession();
	const signInPath = appPath(signInUrl ?? context.signInUrl);
	return (
		<section
			className={`allauth ${embedded ? "allauth-profile-embedded" : "allauth-card"} ${className}`}
			style={style}
			aria-label="Account profile"
		>
			<div className="allauth-stack">
				<h2>
					{section === "profile"
						? "Profile details"
						: section === "security"
							? "Security"
							: "Your account"}
				</h2>
				{session.isPending ? (
					<Loading />
				) : session.error ? (
					<Notice message={authError(session.error)} error />
				) : !session.data ? (
					<p>
						<a href={signInPath}>Sign in</a> to manage your account.
					</p>
				) : (
					<>
						<ProfileForms
							key={`${session.data.user.id}-${section}`}
							user={session.data.user}
							section={section}
							onUpdated={async () => {
								await session.refetch({ query: { disableCookieCache: true } });
								await onUpdated?.();
							}}
						/>
						{section !== "security" && (
							<>
								{context.capabilities?.profileEmails &&
									session.data.user.emailVerified && (
										<ProfileEmails
											key={session.data.user.id}
											onUpdated={onUpdated}
										/>
									)}
								<ConnectedAccounts />
								{context.capabilities?.tenantBilling && (
									<TenantBillingPanel
										key={session.data.user.id}
										basePath={context.basePath}
									/>
								)}
							</>
						)}
						{section !== "profile" && (
							<>
								<SecuritySettings user={session.data.user} />
								{(context.capabilities?.sms ||
									context.capabilities?.phoneSettings) && (
									<PhoneSettings
										key={session.data.user.id}
										basePath={context.basePath}
									/>
								)}
								<Sessions signInUrl={signInPath} />
							</>
						)}
					</>
				)}
			</div>
		</section>
	);
}

/** Controlled native account modal, suitable for any React host application. */
export function UserProfileModal({
	open,
	onClose,
	initialSection = "profile",
	onUpdated,
	className = "",
	style,
}: Appearance & {
	open: boolean;
	onClose: () => void;
	initialSection?: "profile" | "security";
	onUpdated?: () => void | Promise<void>;
}) {
	const [section, setSection] = useState(initialSection);
	useEffect(() => {
		if (open) setSection(initialSection);
	}, [open, initialSection]);
	const sections = ["profile", "security"] as const;
	return (
		<Dialog
			open={open}
			onClose={onClose}
			title="Your account"
			variant="account"
			className={className}
			style={style}
			sidebar={
				<nav
					aria-label="Account sections"
					onKeyDown={(event) => {
						if (
							![
								"ArrowDown",
								"ArrowUp",
								"ArrowRight",
								"ArrowLeft",
								"Home",
								"End",
							].includes(event.key)
						)
							return;
						event.preventDefault();
						const buttons = [
							...event.currentTarget.querySelectorAll<HTMLButtonElement>(
								"button",
							),
						];
						const current = buttons.indexOf(
							document.activeElement as HTMLButtonElement,
						);
						const next =
							event.key === "Home"
								? 0
								: event.key === "End"
									? sections.length - 1
									: (current +
											(["ArrowUp", "ArrowLeft"].includes(event.key) ? -1 : 1) +
											sections.length) %
										sections.length;
						setSection(sections[next]);
						buttons[next]?.focus();
					}}
				>
					<button
						type="button"
						aria-current={section === "profile" ? "page" : undefined}
						onClick={() => setSection("profile")}
					>
						<UserRound size={20} aria-hidden="true" />
						Profile
					</button>
					<button
						type="button"
						aria-current={section === "security" ? "page" : undefined}
						onClick={() => setSection("security")}
					>
						<LockKeyhole size={20} aria-hidden="true" />
						Security
					</button>
				</nav>
			}
		>
			<UserProfile section={section} embedded onUpdated={onUpdated} />
		</Dialog>
	);
}

type Invitation = {
	id: string;
	organizationName: string;
	role: string;
	status: string;
};

function InviteMember({
	organizationId,
	disabled,
}: {
	organizationId: string;
	disabled: boolean;
}) {
	const { client } = useAllAuth();
	const role = client.useActiveMemberRole();
	const id = useId();
	const [email, setEmail] = useState("");
	const [memberRole, setMemberRole] = useState<"member" | "admin">("member");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	if (role.isPending)
		return <Loading>Loading organization permissions…</Loading>;
	if (role.error) return <Notice message={authError(role.error)} error />;
	if (
		!role.data?.role
			.split(",")
			.some((value) => ["owner", "admin"].includes(value.trim()))
	)
		return null;
	async function invite(event: FormEvent) {
		event.preventDefault();
		setBusy(true);
		setError("");
		setMessage("");
		try {
			const response = await client.organization.inviteMember({
				organizationId,
				email: email.trim(),
				role: memberRole,
			});
			if (response.error) throw response.error;
			setEmail("");
			setMessage("Invitation sent.");
		} catch (error) {
			setError(authError(error));
		} finally {
			setBusy(false);
		}
	}
	return (
		<details>
			<summary>Invite a member</summary>
			<form className="allauth-stack" onSubmit={invite}>
				<Notice message={error} error />
				<Notice message={message} />
				<Field label="Email address" id={`${id}-email`}>
					<input
						id={`${id}-email`}
						type="email"
						required
						autoComplete="email"
						value={email}
						onChange={(event) => setEmail(event.target.value)}
						disabled={busy || disabled}
					/>
				</Field>
				<Field label="Organization role" id={`${id}-role`}>
					<select
						id={`${id}-role`}
						value={memberRole}
						onChange={(event) =>
							setMemberRole(event.target.value === "admin" ? "admin" : "member")
						}
						disabled={busy || disabled}
					>
						<option value="member">Member</option>
						<option value="admin">Administrator</option>
					</select>
				</Field>
				<button type="submit" disabled={busy || disabled}>
					{busy ? "Sending…" : "Send invitation"}
				</button>
			</form>
		</details>
	);
}

function OrganizationControls({
	hideCreate = false,
	onSelect,
	onCreate,
	onOrganizationChange,
}: OrganizationHeaderProps) {
	const { client } = useAllAuth();
	const id = useId();
	const organizations = client.useListOrganizations();
	const active = client.useActiveOrganization();
	const [name, setName] = useState("");
	const [slug, setSlug] = useState("");
	const [createdPending, setCreatedPending] = useState<{
		id: string;
		name: string;
		logo?: string | null;
	} | null>(null);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const [invitations, setInvitations] = useState<Invitation[]>([]);
	const [invitationSetups, setInvitationSetups] = useState<
		Record<string, InvitationSetup>
	>({});
	const [invitationsLoading, setInvitationsLoading] = useState(true);
	const [invitationsError, setInvitationsError] = useState("");
	const loadInvitations = useCallback(async () => {
		setInvitationsLoading(true);
		setInvitationsError("");
		try {
			const response = await client.organization.listUserInvitations();
			if (response.error) throw response.error;
			setInvitations(response.data ?? []);
		} catch (error) {
			setInvitationsError(authError(error));
		} finally {
			setInvitationsLoading(false);
		}
	}, [client]);
	useEffect(() => {
		void loadInvitations();
	}, [loadInvitations]);
	async function run(
		action: () => Promise<{ error: unknown }>,
		success: string,
	) {
		setBusy(true);
		setError("");
		setMessage("");
		try {
			const response = await action();
			if (response.error) throw response.error;
			setMessage(success);
			await loadInvitations();
		} catch (error) {
			setError(authError(error));
		} finally {
			setBusy(false);
		}
	}
	return (
		<div className="allauth-stack">
			<Notice message={error} error />
			<Notice message={message} />
			{organizations.isPending ? (
				<Loading>Loading organizations…</Loading>
			) : organizations.error ? (
				<Notice message={authError(organizations.error)} error />
			) : (
				<Field label="Active organization" id={`${id}-select`}>
					<select
						id={`${id}-select`}
						value={active.data?.id ?? ""}
						disabled={busy || active.isPending}
						onChange={(event) => {
							const organizationId = event.target.value || null;
							void run(async () => {
								const response = await client.organization.setActive({
									organizationId,
								});
								const organization = organizations.data?.find(
									(entry) => entry.id === organizationId,
								);
								if (!response.error && organization) {
									await onSelect?.(organization);
									await onOrganizationChange?.(organization, "select");
								}
								return response;
							}, "Organization selected.");
						}}
					>
						<option value="">Personal account</option>
						{organizations.data?.map((organization) => (
							<option key={organization.id} value={organization.id}>
								{organization.name}
							</option>
						))}
					</select>
				</Field>
			)}
			{active.error && <Notice message={authError(active.error)} error />}
			{active.data && (
				<InviteMember
					key={active.data.id}
					organizationId={active.data.id}
					disabled={busy}
				/>
			)}
			{!hideCreate && (
				<details>
					<summary>Create an organization</summary>
					<form
						className="allauth-stack"
						onSubmit={(event) => {
							event.preventDefault();
							void run(async () => {
								const response = createdPending
									? { data: createdPending, error: null }
									: await client.organization.create({
											name: name.trim(),
											slug: slug.trim(),
										});
								if (!response.error && response.data) {
									setCreatedPending(response.data);
									const selected = await client.organization.setActive({
										organizationId: response.data.id,
									});
									if (selected.error) throw selected.error;
									await (onCreate ?? onSelect)?.(response.data);
									await onOrganizationChange?.(response.data, "create");
									setCreatedPending(null);
									setName("");
									setSlug("");
								}
								return response;
							}, "Organization created.");
						}}
					>
						<Field label="Organization name" id={`${id}-name`}>
							<input
								id={`${id}-name`}
								required
								maxLength={200}
								value={name}
								onChange={(event) => setName(event.target.value)}
								disabled={busy}
							/>
						</Field>
						<Field label="Organization URL name" id={`${id}-slug`}>
							<input
								id={`${id}-slug`}
								required
								pattern="[a-z0-9]+(?:-[a-z0-9]+)*"
								maxLength={100}
								value={slug}
								onChange={(event) => setSlug(event.target.value)}
								disabled={busy}
							/>
						</Field>
						<button type="submit" disabled={busy}>
							{busy
								? "Setting up…"
								: createdPending
									? "Retry setup"
									: "Create organization"}
						</button>
					</form>
				</details>
			)}
			<section className="allauth-stack">
				<div className="allauth-row">
					<h3>Your invitations</h3>
					<button
						type="button"
						className="allauth-secondary"
						disabled={invitationsLoading || busy}
						onClick={() => void loadInvitations()}
					>
						Refresh
					</button>
				</div>
				<Notice message={invitationsError} error />
				{invitationsLoading ? (
					<Loading />
				) : invitations.filter((invitation) => invitation.status === "pending")
						.length ? (
					<ul className="allauth-list">
						{invitations
							.filter((invitation) => invitation.status === "pending")
							.map((invitation) => (
								<li key={invitation.id}>
									<div>
										<strong>{invitation.organizationName}</strong>
										<p className="allauth-muted">
											Invited as {invitation.role}
										</p>
									</div>
									<div className="allauth-row">
										<button
											type="button"
											disabled={busy}
											onClick={() =>
												void run(async () => {
													await acceptInvitationAndEnter(
														client,
														invitation.id,
														{
															onSelect,
															onOrganizationChange,
															onCheckpoint: (setup) =>
																setInvitationSetups((previous) => ({
																	...previous,
																	[invitation.id]: setup,
																})),
														},
														invitationSetups[invitation.id],
													);
													return { error: null };
												}, "Invitation accepted.")
											}
										>
											{invitationSetups[invitation.id]
												? "Finish setup"
												: "Accept"}
										</button>
										<button
											type="button"
											className="allauth-secondary"
											disabled={busy}
											onClick={() =>
												void run(
													() =>
														client.organization.rejectInvitation({
															invitationId: invitation.id,
														}),
													"Invitation declined.",
												)
											}
										>
											Decline
										</button>
									</div>
								</li>
							))}
					</ul>
				) : (
					!invitationsError && (
						<p className="allauth-muted">No pending invitations.</p>
					)
				)}
			</section>
		</div>
	);
}

/** Select or create a project organization and respond to real invitations. */
export function OrganizationSwitcher({
	className = "",
	style,
	hideCreate = false,
	signInUrl,
	variant = "default",
	managementMode = "page",
	onSelect,
	onCreate,
	onOrganizationChange,
}: Appearance &
	OrganizationHeaderProps & {
		signInUrl?: string;
		variant?: "default" | "compact";
	}) {
	const context = useAllAuth();
	const session = context.client.useSession();
	if (variant === "compact")
		return (
			<CompactOrganizationSwitcher
				className={className}
				style={style}
				hideCreate={hideCreate}
				managementMode={managementMode}
				onSelect={onSelect}
				onCreate={onCreate}
				onOrganizationChange={onOrganizationChange}
			/>
		);
	return (
		<section
			className={`allauth allauth-card ${className}`}
			style={style}
			aria-label="Organizations"
		>
			<div className="allauth-stack">
				<h2>Organizations</h2>
				{session.isPending ? (
					<Loading />
				) : session.error ? (
					<Notice message={authError(session.error)} error />
				) : !session.data ? (
					<p>
						<a href={appPath(signInUrl ?? context.signInUrl)}>Sign in</a> to
						manage your organizations.
					</p>
				) : !context.capabilities ? (
					<ConfigState />
				) : !context.capabilities.organizations ? (
					<p className="allauth-muted">
						Organizations are not enabled for this app.
					</p>
				) : (
					<OrganizationControls
						key={session.data.user.id}
						hideCreate={hideCreate}
						onSelect={onSelect}
						onCreate={onCreate}
						onOrganizationChange={onOrganizationChange}
					/>
				)}
			</div>
		</section>
	);
}

export { createTenantBillingClient } from "./tenant-billing";
export { TenantBillingPanel };

type SignInStep = AllAuthSessionTask | AllAuthTaskEnrollment;
type TaskAnswer = SignInStep | AllAuthSession | { cancelled: true };

function manualSetupKey(value: string) {
	try {
		const url = new URL(value);
		if (
			url.protocol !== "otpauth:" ||
			url.host !== "totp" ||
			url.username ||
			url.password
		)
			return;
		const key = url.searchParams.get("secret");
		if (key && /^[A-Z2-7]{8,256}={0,6}$/i.test(key)) return key;
	} catch {
		return;
	}
}

/** Resume the current browser's pending sign-in. A pending task does not create a session. */
export function SessionTasks({
	afterSignInUrl,
}: {
	afterSignInUrl?: string;
} = {}) {
	const { t, attributes, errorText } = useAllAuthLocalization();

	const {
		client,
		basePath,
		afterSignInUrl: fallback,
		signInUrl,
	} = useAllAuth();
	const { targetPath } = useAuthReturnTo(afterSignInUrl, fallback, basePath);
	const restart = withAuthReturnTo(signInUrl, targetPath);
	const [step, setStep] = useState<SignInStep>();
	const [offset, setOffset] = useState(0);
	const [busy, setBusy] = useState(false);
	const [failure, setFailure] = useState<{
		local?: "taskUnavailable" | "signInFailed";
		message?: string;
		code?: string;
	}>();
	const [password, setPassword] = useState("");
	const [saved, setSaved] = useState(false);
	const [code, setCode] = useState("");
	const active = useRef<AbortController | null>(null);
	const id = useId();
	const run = useCallback(
		async (
			operation: (signal: AbortSignal) => Promise<{
				data: TaskAnswer | null;
				error: AllAuthClientError | null;
			}>,
			page?: number,
		) => {
			if (active.current) return;
			const controller = new AbortController();
			active.current = controller;
			setBusy(true);
			setFailure(undefined);
			try {
				const { data, error } = await operation(controller.signal);
				if (controller.signal.aborted) return;
				if (error) {
					if (
						error.code === "SESSION_TASK_EXPIRED" ||
						error.code === "PASSWORD_RESET_REQUIRED"
					)
						setStep(undefined);
					setFailure(error);
					return;
				}
				if (!data) return setFailure({ local: "signInFailed" });
				if ("cancelled" in data && data.cancelled === true) {
					setStep(undefined);
					window.location.assign(restart);
					return;
				}
				if (
					"session" in data &&
					data.session?.id &&
					data.user?.id &&
					data.session.userId === data.user.id
				) {
					setStep(undefined);
					window.location.assign(targetPath);
					return;
				}
				if ("task" in data && data.sessionTaskRedirect === true) {
					if (data.task === "verify-sms" && /^\d{4}$/.test(data.suffix)) {
						setStep(data);
						return;
					}
					if (
						data.task === "select-organization" &&
						Array.isArray(data.organizations) &&
						data.organizations.every(
							(item) =>
								typeof item?.id === "string" && typeof item?.name === "string",
						) &&
						typeof data.hasMore === "boolean"
					) {
						setOffset(page ?? 0);
						setStep(data);
						return;
					}
					if (
						data.task === "enroll-mfa" &&
						typeof data.passwordRequired === "boolean"
					) {
						setStep(data);
						return;
					}
				}
				if (
					"method" in data &&
					data.method === "totp" &&
					manualSetupKey(data.totpURI) &&
					Array.isArray(data.backupCodes) &&
					data.backupCodes.length &&
					data.backupCodes.every((item) => typeof item === "string" && item)
				) {
					setStep(data);
					setSaved(false);
					return;
				}
				setFailure({ local: "taskUnavailable" });
			} catch (error) {
				if (!controller.signal.aborted)
					setFailure({ message: authError(error) });
			} finally {
				if (active.current === controller) {
					setPassword("");
					setCode("");
					setBusy(false);
					active.current = null;
				}
			}
		},
		[restart, targetPath],
	);
	const status = useCallback(
		(offset = 0) =>
			run(
				(signal) => client.sessionTasks.status({ offset }, { signal }),
				offset,
			),
		[client, run],
	);
	useEffect(() => {
		void status();
		return () => {
			active.current?.abort();
			active.current = null;
		};
	}, [status]);
	const select = step && "task" in step && step.task === "select-organization";
	const sms = step && "task" in step && step.task === "verify-sms";
	return (
		<div
			{...attributes}
			className="allauth allauth-stack"
			role="group"
			aria-label={t("completeSignIn")}
		>
			<h2 aria-live="polite" aria-atomic="true">
				{sms
					? t("verifyPhone")
					: select
						? t("chooseOrganization")
						: step
							? t("setupAuthenticator")
							: t("completeSignIn")}
			</h2>
			<Notice
				error
				message={
					failure?.local
						? t(failure.local)
						: errorText(failure, failure?.message ?? "")
				}
			/>
			{!step && busy && <Loading />}
			{!step && !busy && (
				<a className="allauth-secondary" href={restart}>
					{t("restartSignIn")}
				</a>
			)}
			{sms && (
				<SmsFactor
					basePath={basePath}
					suffix={step.suffix}
					disabled={busy}
					verify={(input) =>
						run((signal) => client.sessionTasks.verifySms(input, { signal }))
					}
				/>
			)}
			{select && (
				<>
					{step.organizations.map((org) => (
						<button
							key={org.id}
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() =>
								void run((signal) =>
									client.sessionTasks.selectOrganization(
										{ organizationId: org.id },
										{ signal },
									),
								)
							}
						>
							{org.name}
						</button>
					))}
					{!step.organizations.length && (
						<Notice message={t("noOrganizations")} />
					)}
					{(offset > 0 || step.hasMore) && (
						<div className="allauth-row">
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !offset}
								onClick={() => void status(Math.max(0, offset - 50))}
							>
								{t("previous")}
							</button>
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !step.hasMore}
								onClick={() => void status(offset + 50)}
							>
								{t("next")}
							</button>
						</div>
					)}
				</>
			)}
			{step && "task" in step && step.task === "enroll-mfa" && (
				<form
					className="allauth-stack"
					onSubmit={(event) => {
						event.preventDefault();
						void run((signal) =>
							client.sessionTasks.startMfa(
								step.passwordRequired ? { password } : {},
								{ signal },
							),
						);
					}}
				>
					<p>{t("setupHelp")}</p>
					{step.passwordRequired && (
						<PasswordField
							id={id + "-password"}
							value={password}
							onChange={setPassword}
							autoComplete="current-password"
							disabled={busy}
						/>
					)}
					<button
						type="submit"
						className="allauth-primary"
						disabled={busy || (step.passwordRequired && !password)}
					>
						{t("startSetup")}
					</button>
				</form>
			)}
			{step && "totpURI" in step && (
				<form
					className="allauth-stack"
					onSubmit={(event) => {
						event.preventDefault();
						if (saved)
							void run((signal) =>
								client.sessionTasks.verifyMfa({ code }, { signal }),
							);
					}}
				>
					<p>{t("manualKeyHelp")}</p>
					<Field label={t("manualKey")} id={id + "-key"}>
						<input
							id={id + "-key"}
							dir="ltr"
							value={manualSetupKey(step.totpURI)}
							readOnly
							autoComplete="off"
						/>
					</Field>
					<p>{t("saveBackupCodes")}</p>
					<pre dir="ltr" className="allauth-backup-codes">
						{step.backupCodes.join("\n")}
					</pre>
					<label>
						<input
							type="checkbox"
							checked={saved}
							disabled={busy}
							onChange={(event) => setSaved(event.target.checked)}
							required
						/>{" "}
						{t("backupCodesSaved")}
					</label>
					<Field label={t("authenticatorCode")} id={id + "-code"}>
						<input
							id={id + "-code"}
							autoComplete="one-time-code"
							inputMode="numeric"
							pattern="[0-9]{6}"
							maxLength={6}
							value={code}
							onChange={(event) => setCode(event.target.value)}
							required
							disabled={busy}
						/>
					</Field>
					<button
						type="submit"
						className="allauth-primary"
						disabled={busy || !saved || code.length !== 6}
					>
						{t("verifyContinue")}
					</button>
				</form>
			)}
			{step && (
				<button
					type="button"
					className="allauth-back-button"
					disabled={busy}
					onClick={() =>
						void run((signal) => client.sessionTasks.cancel({}, { signal }))
					}
				>
					{t("cancelSignIn")}
				</button>
			)}
		</div>
	);
}

/** Manage the current user's verified secondary email addresses when enabled by their project. */
export function ProfileEmails({
	onUpdated,
}: {
	onUpdated?: () => void | Promise<void>;
} = {}) {
	const { client } = useAllAuth();
	const session = client.useSession();
	const user = session.data?.user;
	if (!user?.emailVerified) return null;
	return (
		<VerifiedContacts key={user.id} client={client} onUpdated={onUpdated} />
	);
}

function VerifiedContacts({
	client,
	onUpdated,
}: {
	client: AllAuthClient;
	onUpdated?: () => void | Promise<void>;
}) {
	const [profile, setProfile] = useState<AllAuthProfileEmails>();
	const [pending, setPending] = useState<{
		requestId: string;
		action: AllAuthProfileEmailRequest["action"];
		email: string;
	}>();
	const [email, setEmail] = useState("");
	const [code, setCode] = useState("");
	const [primary, setPrimary] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const id = useId();
	useEffect(() => {
		const controller = new AbortController();
		void client.profileEmails
			.list({ signal: controller.signal })
			.then(({ data, error }) => {
				if (controller.signal.aborted) return;
				if (error || !data || !Array.isArray(data.addresses))
					setError("Additional addresses are unavailable for this account.");
				else setProfile(data);
			});
		return () => controller.abort();
	}, [client]);
	function reset() {
		setPending(undefined);
		setCode("");
		setPrimary("");
		setError("");
	}
	async function request(input: AllAuthProfileEmailRequest, target: string) {
		if (busy) return;
		setBusy(true);
		reset();
		try {
			const { data, error } = await client.profileEmails.request(input);
			if (error) throw error;
			if (!data?.requestId) throw new Error("Verification could not start.");
			setPending({
				requestId: data.requestId,
				action: input.action,
				email: target,
			});
		} catch (error) {
			setError(authError(error));
		} finally {
			setBusy(false);
		}
	}
	async function verify(event: FormEvent) {
		event.preventDefault();
		if (!pending || busy) return;
		setBusy(true);
		setError("");
		try {
			const { data, error } = await client.profileEmails.verify({
				requestId: pending.requestId,
				code,
				...(pending.action === "promote" && { primaryCode: primary }),
			});
			if (error) throw error;
			if (!data || !Array.isArray(data.addresses))
				throw new Error("Email change could not be confirmed.");
			reset();
			setEmail("");
			setProfile(data);
			await onUpdated?.();
		} catch (error) {
			setError(authError(error));
		} finally {
			setBusy(false);
		}
	}
	return (
		<section className="allauth allauth-profile-section allauth-stack">
			<h3>Verified email addresses</h3>
			<Notice error message={error} />
			{!profile && !error && <Loading />}
			{profile && (
				<>
					<p>{profile.primary} · Primary</p>
					<p className="allauth-muted">
						Only your primary address receives sign-in and password recovery
						messages.
					</p>
					{profile.addresses.map((item) => (
						<div key={item.id} className="allauth-row">
							<span>{item.email}</span>
							{!pending && (
								<>
									{profile.canPromote && (
										<button
											type="button"
											className="allauth-secondary"
											disabled={busy}
											onClick={() =>
												void request(
													{ action: "promote", id: item.id },
													item.email,
												)
											}
										>
											Make primary
										</button>
									)}
									<button
										type="button"
										className="allauth-secondary"
										disabled={busy}
										onClick={() =>
											void request(
												{ action: "remove", id: item.id },
												item.email,
											)
										}
									>
										Remove
									</button>
								</>
							)}
						</div>
					))}
					{pending ? (
						<form className="allauth-stack" onSubmit={verify}>
							<p>
								{pending.action === "add"
									? "If the address is available, check its inbox."
									: pending.action === "remove"
										? "Confirm removal of " + pending.email + "."
										: "Confirm both addresses to switch your primary. Your previous primary stays on your profile."}{" "}
								Codes expire in ten minutes.
							</p>
							<Field
								label={
									"Code for " +
									(pending.action === "remove"
										? profile.primary
										: pending.email)
								}
								id={id + "-code"}
							>
								<input
									id={id + "-code"}
									value={code}
									autoComplete="one-time-code"
									inputMode="numeric"
									pattern="[0-9]{6}"
									maxLength={6}
									onChange={(event) => setCode(event.target.value)}
									required
									disabled={busy}
								/>
							</Field>
							{pending.action === "promote" && (
								<Field
									label={"Code for " + profile.primary}
									id={id + "-primary"}
								>
									<input
										id={id + "-primary"}
										value={primary}
										autoComplete="off"
										inputMode="numeric"
										pattern="[0-9]{6}"
										maxLength={6}
										onChange={(event) => setPrimary(event.target.value)}
										required
										disabled={busy}
									/>
								</Field>
							)}
							<button type="submit" className="allauth-primary" disabled={busy}>
								Confirm change
							</button>
							<button
								type="button"
								className="allauth-back-button"
								disabled={busy}
								onClick={reset}
							>
								Back
							</button>
						</form>
					) : (
						profile.addresses.length < 4 && (
							<form
								className="allauth-stack"
								onSubmit={(event) => {
									event.preventDefault();
									void request(
										{ action: "add", email: email.trim() },
										email.trim(),
									);
								}}
							>
								<Field label="Additional email address" id={id + "-email"}>
									<input
										id={id + "-email"}
										type="email"
										value={email}
										onChange={(event) => setEmail(event.target.value)}
										required
										maxLength={320}
										disabled={busy}
									/>
								</Field>
								<button
									type="submit"
									className="allauth-secondary"
									disabled={
										busy ||
										!email.trim() ||
										email.trim().toLowerCase() === profile.primary.toLowerCase()
									}
								>
									Send verification code
								</button>
							</form>
						)
					)}
				</>
			)}
		</section>
	);
}

/** Opt in to managing the signed-in user's remembered browsers. Requires the device security API. */
export function TrustedDevices() {
	const { client, signInUrl } = useAllAuth();
	const user = client.useSession().data?.user;
	if (!user?.emailVerified || user.isAnonymous) return null;
	return <DeviceSecurity key={user.id} client={client} signInUrl={signInUrl} />;
}

function DeviceSecurity({
	client,
	signInUrl,
}: {
	client: AllAuthClient;
	signInUrl: string;
}) {
	const [page, setPage] = useState<AllAuthDeviceSecurity>();
	const [offset, setOffset] = useState(0);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [password, setPassword] = useState("");
	const [code, setCode] = useState("");
	const [confirmAll, setConfirmAll] = useState(false);
	const active = useRef<AbortController | null>(null);
	const id = useId();
	type Change =
		| { action: "reverify"; password: string; code?: string }
		| {
				action: "forget";
				target: Parameters<AllAuthClient["sessionSecurity"]["forgetDevice"]>[0];
		  };
	const load = useCallback(
		async (next: number, change?: Change) => {
			if (active.current) return;
			const controller = new AbortController();
			const { signal } = controller;
			active.current = controller;
			setBusy(true);
			setError("");
			setConfirmAll(false);
			try {
				if (change) {
					const result =
						change.action === "forget"
							? await client.sessionSecurity.forgetDevice(change.target, {
									signal,
								})
							: await client.sessionSecurity.reverify(
									{ password: change.password, code: change.code },
									{ signal },
								);
					if (signal.aborted) return;
					if (result.error) {
						if (
							!["REVERIFICATION_REQUIRED", "SIGN_IN_REQUIRED"].includes(
								result.error.code ?? "",
							)
						)
							throw result.error;
						setError("Confirm your identity and try again.");
					}
				}
				const { data, error } = await client.sessionSecurity.devices(
					{ offset: next },
					{ signal },
				);
				if (signal.aborted) return;
				if (
					error ||
					!data ||
					!Array.isArray(data.devices) ||
					!data.reverification
				) {
					setPage(undefined);
					throw error || new Error("Remembered devices are unavailable.");
				}
				setPage(data);
				setOffset(next);
			} catch (error) {
				if (!signal.aborted) setError(authError(error));
			} finally {
				if (active.current === controller) {
					setPassword("");
					setCode("");
					active.current = null;
					setBusy(false);
				}
			}
		},
		[client],
	);
	useEffect(() => {
		void load(0);
		return () => {
			active.current?.abort();
			active.current = null;
		};
	}, [load]);
	const proof = page?.reverification;
	return (
		<section className="allauth allauth-profile-section allauth-stack">
			<h3>Remembered devices</h3>
			<p>
				Forgetting a device removes recognition or two-factor trust. Your active
				sessions stay signed in.
			</p>
			<Notice error message={error} />
			{!page && !error && <Loading />}
			{!page && error && (
				<button
					type="button"
					className="allauth-secondary"
					disabled={busy}
					onClick={() => void load(0)}
				>
					Try again
				</button>
			)}
			{page && proof && (
				<>
					{!page.devices.length && <p>No remembered devices on this page.</p>}
					{page.devices.length > 0 &&
						!proof.fresh &&
						(proof.method === "sign-in" ? (
							<a className="allauth-secondary" href={signInUrl}>
								Sign in again to forget devices
							</a>
						) : (
							<form
								className="allauth-stack"
								onSubmit={(event) => {
									event.preventDefault();
									void load(offset, {
										action: "reverify",
										password,
										...(proof.method === "password-totp" && { code }),
									});
								}}
							>
								<p>Confirm your identity before forgetting devices.</p>
								<PasswordField
									id={id + "-password"}
									value={password}
									onChange={setPassword}
									disabled={busy}
									autoComplete="current-password"
									maxLength={128}
								/>
								{proof.method === "password-totp" && (
									<Field id={id + "-code"} label="New authenticator code">
										<input
											id={id + "-code"}
											value={code}
											required
											inputMode="numeric"
											autoComplete="one-time-code"
											pattern="[0-9]{6}"
											maxLength={6}
											disabled={busy}
											onChange={(event) => setCode(event.target.value)}
										/>
									</Field>
								)}
								<button
									type="submit"
									className="allauth-primary"
									disabled={
										busy ||
										!password ||
										(proof.method === "password-totp" && code.length !== 6)
									}
								>
									Confirm identity
								</button>
							</form>
						))}
					{page.devices.map((device) => (
						<div key={device.kind + ":" + device.id} className="allauth-row">
							<div>
								<strong>
									{device.kind === "mfa"
										? "Two-factor trust"
										: "Recognized device"}
									{device.current ? " · This browser" : ""}
								</strong>
								<p>
									{device.lastSeenAt
										? "Last seen " +
											new Date(device.lastSeenAt).toLocaleString()
										: "Added " +
											new Date(device.createdAt).toLocaleString()}{" "}
									· Expires {new Date(device.expiresAt).toLocaleDateString()}
								</p>
							</div>
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !proof.fresh}
								onClick={() =>
									void load(0, {
										action: "forget",
										target: { id: device.id, kind: device.kind },
									})
								}
							>
								Forget
							</button>
						</div>
					))}
					{(offset > 0 || page.hasMore) && (
						<div className="allauth-row">
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !offset}
								onClick={() => void load(Math.max(0, offset - 50))}
							>
								Previous
							</button>
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !page.hasMore}
								onClick={() => void load(offset + 50)}
							>
								Next
							</button>
						</div>
					)}
					{page.devices.length > 0 &&
						(confirmAll ? (
							<div className="allauth-stack">
								<p>
									Forget all devices, including this browser and devices on
									other pages?
								</p>
								<button
									type="button"
									className="allauth-primary"
									disabled={busy || !proof.fresh}
									onClick={() =>
										void load(0, { action: "forget", target: { all: true } })
									}
								>
									Confirm forgetting all devices
								</button>
								<button
									type="button"
									className="allauth-secondary"
									disabled={busy}
									onClick={() => setConfirmAll(false)}
								>
									Cancel
								</button>
							</div>
						) : (
							<button
								type="button"
								className="allauth-secondary"
								disabled={busy || !proof.fresh}
								onClick={() => setConfirmAll(true)}
							>
								Forget all devices
							</button>
						))}
				</>
			)}
		</section>
	);
}
