import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { getAuthEnvironment } from "@/lib/auth-environment";
import { publicRegistrationSchema } from "@/lib/auth-policy/registration";
import {
	authConfiguration,
	authOrigin,
	projectEmailEnvironment,
} from "@/lib/configuration";
import { portalHeader } from "@/lib/domains/edge";
import { verifiedHostedOAuthContinuation } from "@/lib/domains/hosted-oauth-continuation";
import type {
	HostedSdkSearchParams,
	HostedSdkView,
} from "@/lib/domains/hosted-sdk-policy";
import {
	hostedAuthRedirectRequest,
	hostedSdkBasePath,
	hostedSdkViewRequest,
} from "@/lib/domains/hosted-sdk-policy";
import { hostedSdkSelectionMode } from "@/lib/domains/hosted-sdk-selection";
import {
	portalSession,
	readPortalIssuerContext,
	withPortalHeadersEngine,
} from "@/lib/domains/hosting";
import { emailConfigured } from "@/lib/email/send";
import { isProjectWriterUnavailable } from "@/lib/projects/project-engine-unavailable";
import { getCallbackURL } from "@/lib/shared";
import { publicSDKConfiguration } from "@/sdk/branding";
import { HostedProjectAuth } from "./hosted-project-auth";
import { HostedProjectIssuerNavigation } from "./hosted-project-auth-status";
import { HostedProjectUnavailable } from "./hosted-project-unavailable";
import { PlatformHostedAuth } from "./platform-hosted-auth";
import { PlatformSignIn } from "./platform-sign-in";

export type HostedProjectAuthPageProps = {
	searchParams: Promise<HostedSdkSearchParams>;
};

function HostedProjectMethodUnavailable({
	destination,
}: {
	destination: string;
}) {
	const signIn = `/sign-in?${new URLSearchParams({ returnTo: destination })}`;
	return (
		<section
			className="mx-auto max-w-sm space-y-3 px-6 py-12 text-center"
			role="status"
		>
			<h1 className="text-lg font-semibold">Sign-in option unavailable</h1>
			<p className="text-sm text-muted-foreground">
				This authentication method is unavailable for this application.
			</p>
			<a className="text-sm underline" href={signIn}>
				Back to sign in
			</a>
		</section>
	);
}

/** Select the project view only on a reverified project hostname. */
export async function HostedProjectAuthPage({
	view,
	searchParams,
}: HostedProjectAuthPageProps & { view: HostedSdkView }) {
	const requestHeaders = await headers();
	const search = await searchParams;
	// Old bookmarks can request the former interface. Preserve their remaining parameters.
	const { interface: requestedInterface, sessionTask, ...params } = search;
	if (
		sessionTask !== undefined &&
		(sessionTask !== "1" ||
			view !== "twoFactor" ||
			!requestHeaders.has(portalHeader))
	)
		redirect("/auth-error");
	if (requestedInterface !== undefined && requestedInterface !== "legacy")
		redirect("/auth-error");
	if (!requestHeaders.has(portalHeader)) {
		if (view === "signIn") return <PlatformSignIn />;
		if (
			view === "twoFactor" ||
			view === "enterpriseSignIn" ||
			view === "signOut"
		)
			return <PlatformHostedAuth view={view} />;
		if (view === "authRedirect") {
			const origin = authOrigin(await getAuthEnvironment());
			const request = hostedAuthRedirectRequest(
				params,
				origin,
				"accounts",
				(path) => getCallbackURL(new URLSearchParams({ callbackUrl: path })),
			);
			if (!request) redirect("/auth-error");
			if (request.issuer)
				return (
					<HostedProjectIssuerNavigation destination={request.destination} />
				);
			if (
				request.oauthQuery &&
				!(await verifyPlatformQuery(origin, request.oauthQuery))
			)
				redirect("/auth-error");
			redirect(
				(await portalSession(requestHeaders))
					? request.destination
					: request.signIn,
			);
		}
		const request = hostedSdkViewRequest(view, params);
		if (!request) redirect("/auth-error");
		if (
			request.oauthQuery &&
			!(await verifyPlatformQuery(
				authOrigin(await getAuthEnvironment()),
				request.oauthQuery,
			))
		)
			redirect("/auth-error");
		const raw = params.returnTo ?? params.callbackUrl;
		const destination =
			!request.oauthQuery && view !== "authCallback" && typeof raw === "string"
				? getCallbackURL(new URLSearchParams({ callbackUrl: raw }))
				: request.destination;
		return (
			<PlatformHostedAuth
				view={view}
				destination={destination}
				resetStatus={request.resetStatus}
				callbackStatus={request.callbackStatus}
			/>
		);
	}

	const env = await getAuthEnvironment();
	const result = await withPortalHeadersEngine(
		requestHeaders,
		async (engine, _bound, binding) => {
			if (!binding) return null;
			const mode = await hostedSdkSelectionMode(
				env,
				binding.project,
				binding.kind,
			);

			const active = mode === "allauth";
			const rejected = {
				kind: "redirect",
				destination: "/auth-error",
			} as const;

			if (view === "authRedirect") {
				const request = hostedAuthRedirectRequest(
					params,
					`https://${binding.hostname}`,
					binding.kind,
				);
				if (
					!request ||
					(request.oauthQuery &&
						!(await verifiedHostedOAuthContinuation(
							engine,
							binding.hostname,
							request.oauthQuery,
						)))
				)
					return rejected;
				if (request.issuer)
					return { kind: "issuer", destination: request.destination } as const;
				const destination = (await portalSession(requestHeaders))
					? request.destination
					: request.signIn;
				return { kind: "redirect", destination } as const;
			}
			const request = hostedSdkViewRequest(view, params, binding.kind);
			if (!request) return rejected;
			if (
				request.oauthQuery &&
				!(await verifiedHostedOAuthContinuation(
					engine,
					binding.hostname,
					request.oauthQuery,
				))
			)
				return rejected;
			const configRequest = new Request(
				`https://${binding.hostname}/api/auth/sdk/config`,
				{
					headers: { accept: "application/json" },
				},
			);
			const unavailable = { kind: "unavailable" } as const;
			const config = await engine.dispatch(configRequest).catch(() => null);
			if (!config?.ok) return unavailable;
			const data: unknown = await config.json().catch(() => null);
			if (!data || typeof data !== "object") return unavailable;
			{
				try {
					publicSDKConfiguration(data);
				} catch {
					return unavailable;
				}
			}
			const showPassword =
				"emailPassword" in data && data.emailPassword === true;
			const registration = publicRegistrationSchema
				.optional()
				.safeParse("registration" in data ? data.registration : undefined);
			if (!registration.success) return unavailable;
			const showEmail = emailConfigured(
				projectEmailEnvironment(env, binding.project.slug),
			);
			const showSso =
				active &&
				"enterpriseSSO" in data &&
				typeof data.enterpriseSSO === "boolean"
					? data.enterpriseSSO
					: authConfiguration(env).enterpriseSSO;
			const showRecovery = showPassword && showEmail;
			const requiresPassword =
				request.username || (view === "resetPassword" && !request.resetStatus);
			const requiresEmail = view === "magicLink" || view === "emailOtp";
			if (
				(requiresPassword && !showPassword) ||
				(requiresEmail && !showEmail) ||
				(view === "forgotPassword" && !showRecovery) ||
				(view === "enterpriseSignIn" && !showSso)
			) {
				return {
					kind: "method-unavailable",
					destination: request.destination,
				} as const;
			}
			return {
				kind: "form",
				component: (
					<HostedProjectAuth
						registration={registration.data}
						sessionTask={sessionTask === "1"}
						view={request.username ? "username" : view}
						basePath={hostedSdkBasePath}
						destination={request.destination}
						resetStatus={request.resetStatus}
						callbackStatus={request.callbackStatus}
						showRecovery={showRecovery}
						showPassword={showPassword}
						showEmail={showEmail}
						showSso={showSso}
						showBroker={
							!("googleProvider" in data && data.googleProvider === "google")
						}
					/>
				),
			} as const;
		},
	).catch((error: unknown) => {
		if (!isProjectWriterUnavailable(error)) throw error;
		return { kind: "unavailable" } as const;
	});

	if (!result) return <HostedProjectUnavailable />;
	if (result.kind === "unavailable") return <HostedProjectUnavailable />;
	if (result.kind === "method-unavailable")
		return <HostedProjectMethodUnavailable destination={result.destination} />;
	if (result.kind === "redirect") redirect(result.destination);
	if (result.kind === "issuer")
		return <HostedProjectIssuerNavigation destination={result.destination} />;
	return result.component;
}

async function verifyPlatformQuery(origin: string, query: string) {
	const response = await readPortalIssuerContext(
		new Request(`${origin}/api/oauth/context?${query}`),
	);
	if (!response.ok) return false;
	const result: unknown = await response.json().catch(() => null);
	return Boolean(
		result &&
			typeof result === "object" &&
			"continueURL" in result &&
			result.continueURL === `/oauth2/continue?${query}`,
	);
}
