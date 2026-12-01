"use client";

import { useSearchParams } from "next/navigation";
import { localNavigation } from "@/lib/auth-navigation";
import { useConfiguration } from "@/lib/configuration-client";
import type {
	HostedAuthCallbackStatus,
	HostedPasswordResetStatus,
	HostedSdkForm,
} from "@/lib/domains/hosted-sdk-policy";
import { oauthBrowserQuery, platformSignInQuery } from "@/lib/oauth-browser";
import { completeAuthentication, getCallbackURL } from "@/lib/shared";
import { AllAuthProvider } from "@/sdk/react";
import { HostedProjectAuth } from "./hosted-project-auth";
import { HostedProjectSignOut } from "./hosted-project-auth-status";
import { HostedProjectMfa, HostedProjectSso } from "./hosted-project-forms";
import { LogoIcon } from "./logo";

export function PlatformHostedAuth({
	view,
	destination: checkedDestination,
	resetStatus,
	callbackStatus,
}: {
	view: HostedSdkForm;
	destination?: string;
	resetStatus?: HostedPasswordResetStatus;
	callbackStatus?: HostedAuthCallbackStatus;
}) {
	const params = platformSignInQuery(useSearchParams());
	const query = new URLSearchParams(params.toString());
	const signInHref =
		localNavigation("/sign-in", "https://allauth.invalid", query) ?? "/sign-in";
	const { data: configuration, error } = useConfiguration();
	const signed = oauthBrowserQuery(query);
	const destination =
		checkedDestination ??
		(signed ? `/oauth2/continue?${signed}` : getCallbackURL(query));
	if (view === "signOut")
		return (
			<AllAuthProvider
				basePath="/api/auth"
				capabilities={{
					google: false,
					emailPassword: false,
					organizations: true,
					twoFactor: true,
				}}
			>
				<HostedProjectSignOut destination={signInHref} />
			</AllAuthProvider>
		);
	const capabilities = {
		...configuration,
		google: configuration?.google === true,
		emailPassword: configuration?.emailPassword !== false,
		organizations: true,
		twoFactor: true,
	};
	if (view !== "twoFactor" && view !== "enterpriseSignIn") {
		if (!configuration)
			return error ? (
				<p role="alert">Authentication configuration could not be loaded.</p>
			) : (
				<p role="status">Loading authentication…</p>
			);

		if (
			(view === "forgotPassword" &&
				(!capabilities.emailPassword || !configuration.email)) ||
			((view === "emailOtp" || view === "magicLink") && !configuration.email) ||
			(view === "resetPassword" && !resetStatus && !capabilities.emailPassword)
		)
			return (
				<p role="status">
					This authentication method is unavailable.{" "}
					<a href={signInHref}>Back to sign in</a>
				</p>
			);
		return (
			<HostedProjectAuth
				view={view}
				basePath="/api/auth"
				capabilities={capabilities}
				destination={destination}
				resetStatus={resetStatus}
				callbackStatus={callbackStatus}
				showPassword={capabilities.emailPassword}
				showRecovery={capabilities.emailPassword && configuration.email}
				showEmail={configuration.email}
				showGithub={configuration.github}
				showSso={configuration.enterpriseSSO}
				showBroker={false}
			/>
		);
	}
	return (
		<div className="mx-auto w-full max-w-lg px-4">
			<AllAuthProvider
				basePath="/api/auth"
				capabilities={capabilities}
				branding={{ name: "AllAuth", logo: <LogoIcon className="size-8" /> }}
			>
				{view === "twoFactor" && (
					<HostedProjectMfa
						destination={destination}
						signInHref={signInHref}
						oauthQuery={signed?.toString()}
						onVerified={async (data) => {
							if (data.redirect === true && typeof data.url === "string") {
								const target = new URL(data.url, window.location.origin);
								if (
									target.username ||
									target.password ||
									[
										"javascript:",
										"data:",
										"vbscript:",
										"file:",
										"blob:",
										"about:",
									].includes(target.protocol)
								)
									throw new Error("Invalid authorization continuation");
								window.location.assign(target.href);
								return;
							}
							if (
								!data.user ||
								typeof data.user !== "object" ||
								!("id" in data.user)
							)
								throw new Error(
									"Sign-in could not be confirmed. Please try again.",
								);
							await completeAuthentication(query, data);
						}}
					/>
				)}
				{view === "enterpriseSignIn" && (
					<HostedProjectSso
						destination={destination}
						signInHref={signInHref}
						showPassword={configuration?.emailPassword !== false}
					/>
				)}
			</AllAuthProvider>
		</div>
	);
}
