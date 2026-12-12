"use client";

import { useState } from "react";
import type { PublicRegistration } from "@/lib/auth-policy/registration";
import type {
	HostedAuthCallbackStatus,
	HostedPasswordResetStatus,
	HostedSdkForm,
} from "@/lib/domains/hosted-sdk-policy";
import { PhoneSignUp } from "@/sdk/phone";
import type { AllAuthCapabilities } from "@/sdk/react";
import {
	AllAuthProvider,
	ForgotPassword,
	ResetPassword,
	SignUp,
	signInWithPopup,
	useAllAuth,
	withAuthReturnTo,
} from "@/sdk/react";
import {
	HostedProjectAuthCallback,
	HostedProjectResetStatus,
	HostedProjectSignOut,
} from "./hosted-project-auth-status";
import { HostedProjectEmailStatus } from "./hosted-project-email-status";
import {
	HostedProjectCard,
	HostedProjectEmail,
	HostedProjectMfa,
	HostedProjectPasswordSignup,
	HostedProjectSignIn,
	HostedProjectSso,
	HostedProjectUsername,
	HostedRegistration,
} from "./hosted-project-forms";
import { HostedSessionTasks } from "./hosted-session-tasks";
import "@/sdk/styles.css";

type HostedProjectAuthProps = {
	sessionTask?: boolean;
	view: HostedSdkForm;
	basePath: string;
	destination: string;
	capabilities?: AllAuthCapabilities;
	registration?: PublicRegistration;
	showGithub?: boolean;
	resetStatus?: HostedPasswordResetStatus;
	callbackStatus?: HostedAuthCallbackStatus;
	showRecovery: boolean;
	showBroker: boolean;
	showPassword: boolean;
	showEmail: boolean;
	showSso: boolean;
};

function HostedProjectProviderButtons({
	destination,
	showBroker,
	includeNative,
	signUp = false,
	showGithub = false,
	controls,
}: {
	destination: string;
	showBroker: boolean;
	includeNative: boolean;
	signUp?: boolean;
	showGithub?: boolean;
	controls?: {
		disabled: boolean;
		cancelAutofill: () => void;
		setPending: (pending: boolean) => void;
	};
}) {
	const { capabilities, client, basePath } = useAllAuth();
	const [popup, setPopup] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	if (!capabilities || (signUp && capabilities.signUpEnabled === false))
		return null;
	const providers = [
		...(includeNative && capabilities.oidcLabel
			? (["allauth_oidc"] as const)
			: []),
		...(["apple", "google", "microsoft"] as const).filter(
			(provider) => includeNative && capabilities[provider],
		),
		...(showGithub ? (["github"] as const) : []),
		...(showBroker ? (["allauth"] as const) : []),
	];
	if (!providers.length) return null;
	const labels = {
		allauth_oidc: capabilities.oidcLabel,
		apple: "Apple",
		github: "GitHub",
		google: "Google",
		microsoft: "Microsoft",
		allauth: "AllAuth",
	};
	async function start(provider: (typeof providers)[number]) {
		controls?.cancelAutofill();
		controls?.setPending(true);
		setBusy(true);
		setError("");
		try {
			const callbackURL = new URL(destination, window.location.origin).href;
			if (popup && capabilities?.oauthPopup) {
				await signInWithPopup(
					client,
					{
						provider:
							provider === "google"
								? capabilities.googleProvider || "allauth"
								: provider,
						callbackURL,
					},
					basePath,
				);
				return;
			}
			const result = await client.signIn.social({
				provider:
					provider === "google"
						? capabilities?.googleProvider || "allauth"
						: provider,
				callbackURL,
				...(signUp ? { newUserCallbackURL: callbackURL } : {}),
			});
			if (result.error || !result.data?.redirect || !result.data.url)
				throw new Error(
					result.error?.message || "AllAuth sign-in could not be started.",
				);
		} catch (cause) {
			setError(
				cause instanceof Error
					? cause.message
					: "AllAuth sign-in could not be started.",
			);
			setBusy(false);
			controls?.setPending(false);
		}
	}
	return (
		<>
			{capabilities.oauthPopup && (
				<label>
					<input
						type="checkbox"
						checked={popup}
						disabled={busy || controls?.disabled}
						onChange={(event) => setPopup(event.target.checked)}
					/>{" "}
					Open provider sign-in in a new window
				</label>
			)}
			{providers.map((provider) => (
				<button
					key={provider}
					type="button"
					className="allauth-secondary allauth-social-button w-full"
					disabled={busy || controls?.disabled}
					onClick={() => void start(provider)}
				>
					{busy ? "Connecting…" : `Continue with ${labels[provider]}`}
				</button>
			))}
			{error && (
				<p role="alert" className="allauth-error">
					{error}
				</p>
			)}
		</>
	);
}

function HostedProjectChoices({
	view,
	destination,

	showPassword,
	showEmail,
	showSso,
}: Pick<HostedProjectAuthProps, "view" | "destination"> &
	Partial<
		Pick<HostedProjectAuthProps, "showPassword" | "showEmail" | "showSso">
	>) {
	const { capabilities, challenge } = useAllAuth();
	if (challenge) {
		const challengeQuery = new URLSearchParams({ callbackUrl: destination });
		return (
			<div className="allauth flex flex-wrap justify-center gap-4 text-sm">
				<a
					className="underline"
					href={withAuthReturnTo("/sign-in", destination)}
				>
					Back to sign in
				</a>
				<a className="underline" href={`/two-factor?${challengeQuery}`}>
					More verification options
				</a>
			</div>
		);
	}
	return (
		<div className="allauth space-y-3 text-center">
			{view === "signIn" && capabilities && (
				<nav
					className="flex flex-wrap justify-center gap-x-4 gap-y-2 text-sm"
					aria-label="Sign-in methods"
				>
					{showPassword && (
						<a
							className="underline"
							href={withAuthReturnTo("/sign-in?method=username", destination)}
						>
							Sign in with a username
						</a>
					)}
					{showEmail && (
						<>
							<a
								className="underline"
								href={withAuthReturnTo("/magic-link", destination)}
							>
								Use an email link
							</a>
							<a
								className="underline"
								href={withAuthReturnTo("/email-otp", destination)}
							>
								Use an email code
							</a>
						</>
					)}
					{showSso && (
						<a
							className="underline"
							href={withAuthReturnTo("/enterprise-sign-in", destination)}
						>
							Sign in with your organization
						</a>
					)}
					{showPassword &&
						showEmail &&
						capabilities.emailVerificationRequired !== false && (
							<a
								className="underline"
								href={withAuthReturnTo("/verify-email", destination)}
							>
								Resend verification email
							</a>
						)}
				</nav>
			)}
		</div>
	);
}

function HostedProjectSignUp({
	destination,
	registration,
	showBroker,
	showGithub,
	showEmail,
}: Pick<
	HostedProjectAuthProps,
	"destination" | "registration" | "showBroker" | "showEmail" | "showGithub"
>) {
	const { capabilities, branding, basePath } = useAllAuth();
	const [phoneOpen, setPhoneOpen] = useState(false);
	const phoneSignUp =
		capabilities &&
		"phoneSignUp" in capabilities &&
		capabilities.phoneSignUp === true &&
		capabilities.signUpEnabled !== false;
	const phone = phoneSignUp && (
		<PhoneSignUp
			basePath={basePath}
			onOpen={() => setPhoneOpen(true)}
			cancel={() => setPhoneOpen(false)}
			complete={(result) => {
				if (result.sessionTaskRedirect)
					window.location.assign(
						"/two-factor?" +
							new URLSearchParams({
								sessionTask: "1",
								callbackUrl: destination,
							}),
					);
				else window.location.assign(destination);
			}}
		/>
	);
	const passwordSignup =
		capabilities?.emailPassword === true &&
		capabilities.signUpEnabled !== false;
	const title = branding?.name
		? `Create your ${branding.name} account`
		: "Create your account";
	const footer = (
		<p>
			Already have an account?{" "}
			<a href={withAuthReturnTo("/sign-in", destination)}>Sign in</a>
		</p>
	);
	const choices = (
		<>
			<HostedProjectProviderButtons
				destination={destination}
				showBroker={showBroker}
				includeNative={passwordSignup || !!registration}
				showGithub={showGithub}
				signUp
			/>
			<HostedProjectChoices view="signUp" destination={destination} />
		</>
	);
	// The hosted wrapper already handled the waitlist and agreement. Keep
	// provider-only registration on this screen without a second SDK prompt.
	if (
		(registration &&
			capabilities &&
			!capabilities.emailPassword &&
			capabilities.signUpEnabled !== false) ||
		((showBroker || showGithub) &&
			capabilities &&
			capabilities.signUpEnabled !== false &&
			!capabilities.emailPassword &&
			!capabilities.google &&
			!capabilities.apple &&
			!capabilities.microsoft &&
			!capabilities.oidcLabel)
	) {
		return (
			<HostedProjectCard showBrandName={false} title={title} footer={footer}>
				{phone}
				{!phoneOpen && choices}
			</HostedProjectCard>
		);
	}
	if (passwordSignup) {
		return (
			<>
				<HostedProjectCard showBrandName={false} title={title} footer={footer}>
					{phone}
					{!phoneOpen && (
						<HostedProjectPasswordSignup
							destination={destination}
							showEmail={showEmail}
						/>
					)}
				</HostedProjectCard>
				{!phoneOpen && choices}
			</>
		);
	}
	return (
		<>
			<SignUp
				afterSignUpUrl={destination}
				checkEmailUrl={showEmail ? "/verify-email" : undefined}
				signInUrl="/sign-in"
			/>
			{choices}
		</>
	);
}

/** First-party project account forms using only the verified same-origin hosted transport. */
export function HostedProjectAuth({
	sessionTask,
	view,
	basePath,
	destination,

	capabilities,
	registration,
	showGithub,
	resetStatus,
	callbackStatus,
	showRecovery,
	showBroker,
	showPassword,
	showEmail,
	showSso,
}: HostedProjectAuthProps) {
	const mainForm =
		view === "signIn" ||
		view === "forgotPassword" ||
		(view === "resetPassword" && !resetStatus);
	const continuation = { destination };
	return (
		<div className="mx-auto w-full max-w-lg space-y-4">
			<AllAuthProvider
				basePath={basePath}
				capabilities={capabilities}
				signInUrl="/sign-in"
				afterSignInUrl={destination}
				afterSignUpUrl={destination}
			>
				{view === "signIn" && (
					<HostedProjectSignIn
						{...continuation}
						showRecovery={showRecovery}
						renderProviders={(controls) => (
							<HostedProjectProviderButtons
								destination={destination}
								showBroker={showBroker}
								includeNative
								controls={controls}
							/>
						)}
					/>
				)}
				{view === "signUp" && (
					<HostedRegistration
						key={JSON.stringify(registration)}
						settings={registration}
						destination={destination}
					>
						<HostedProjectSignUp
							destination={destination}
							registration={registration}
							showBroker={showBroker}
							showGithub={showGithub}
							showEmail={showEmail}
						/>
						{registration && (
							<HostedProjectChoices
								view="signIn"
								destination={destination}
								showEmail={showEmail}
								showSso={showSso}
							/>
						)}
					</HostedRegistration>
				)}
				{view === "forgotPassword" && (
					<ForgotPassword
						afterSignInUrl={destination}
						resetPasswordUrl="/reset-password"
					/>
				)}
				{view === "resetPassword" &&
					(resetStatus ? (
						<HostedProjectResetStatus
							status={resetStatus}
							destination={destination}
							showRecovery={showRecovery}
						/>
					) : (
						<ResetPassword afterSignInUrl={destination} />
					))}
				{registration &&
					(view === "magicLink" ||
						view === "emailOtp" ||
						view === "enterpriseSignIn") && (
						<p className="text-center text-sm">
							Creating an account?{" "}
							<a href={withAuthReturnTo("/sign-up", destination)}>
								Start with sign-up
							</a>
						</p>
					)}
				{view === "username" && <HostedProjectUsername {...continuation} />}
				{(view === "magicLink" || view === "emailOtp") && (
					<HostedProjectEmail method={view} {...continuation} />
				)}
				{view === "enterpriseSignIn" && (
					<HostedProjectSso showPassword={showPassword} {...continuation} />
				)}
				{view === "twoFactor" &&
					(sessionTask ? (
						<HostedSessionTasks destination={destination} basePath={basePath} />
					) : (
						<HostedProjectMfa {...continuation} />
					))}
				{view === "signOut" && (
					<HostedProjectSignOut destination={destination} />
				)}
				{view === "authCallback" && (
					<HostedProjectAuthCallback
						status={callbackStatus}
						destination={destination}
					/>
				)}
				{(view === "verifyEmail" ||
					view === "resetLinkSent" ||
					view === "magicLinkSent") && (
					<HostedProjectEmailStatus
						key={view}
						view={view}
						showEmail={showEmail}
						{...continuation}
					/>
				)}
				{mainForm && (
					<HostedProjectChoices
						view={view}
						destination={destination}
						showPassword={showPassword}
						showEmail={showEmail}
						showSso={showSso}
					/>
				)}
			</AllAuthProvider>
		</div>
	);
}
