import "./globals.css";
import "@/components/console/console.css";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import { headers } from "next/headers";
import { SiteFrame } from "@/components/console/site-frame";
import { HostedAccountHeader } from "@/components/hosted-account-header";
import { HostedOrganizationProvider } from "@/components/hosted-organization-client";
import { HostedPresentationGuard } from "@/components/hosted-presentation-guard";
import { HostedProjectUnavailable } from "@/components/hosted-project-unavailable";
import Providers from "@/components/providers";
import { portalBranding } from "@/lib/branding/portal";
import { applicationMetadata } from "@/lib/branding/presentation";
import { portalHeader } from "@/lib/domains/edge";
import { hostedPresentation } from "@/lib/domains/hosted-organization-preview";
import { hostedSdkBasePath } from "@/lib/domains/hosted-sdk-policy";
import { isProjectWriterUnavailable } from "@/lib/projects/project-engine-unavailable";

export async function generateMetadata() {
	const branding = await portalBranding(await headers()).catch(
		(error: unknown) => {
			if (!isProjectWriterUnavailable(error)) throw error;
			return null;
		},
	);
	return applicationMetadata(branding);
}
export default async function RootLayout({
	children,
}: {
	children: React.ReactNode;
}) {
	const requestHeaders = await headers();
	const mode = await hostedPresentation(requestHeaders).catch(
		(error: unknown) => {
			if (!isProjectWriterUnavailable(error)) throw error;
			return null;
		},
	);
	const frame = (
		<SiteFrame header={<HostedAccountHeader />}>{children}</SiteFrame>
	);
	return (
		<html lang="en" suppressHydrationWarning>
			<body
				className={`${GeistSans.variable} ${GeistMono.variable} font-sans min-h-screen bg-background`}
			>
				{mode === null ||
				(mode === undefined && requestHeaders.has(portalHeader)) ? (
					<HostedProjectUnavailable />
				) : (
					<Providers>
						<HostedOrganizationProvider
							enabled
							basePath={mode ? hostedSdkBasePath : "/api/auth"}
						>
							{mode ? (
								<HostedPresentationGuard mode={mode}>
									{frame}
								</HostedPresentationGuard>
							) : (
								frame
							)}
						</HostedOrganizationProvider>
					</Providers>
				)}
			</body>
		</html>
	);
}
