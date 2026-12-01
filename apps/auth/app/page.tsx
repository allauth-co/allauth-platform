import { headers } from "next/headers";
import { redirect } from "next/navigation";
import type { Metadata } from "next";
import { Homepage } from "@/components/marketing/homepage";
import { edgeHeaders, portalHeader } from "@/lib/domains/edge";
import { portalSession } from "@/lib/domains/hosting";

export const metadata: Metadata = {
	title: "AllAuth, Authentication for every app",
	description:
		"Add branded sign-in, secure accounts and organization access to your app. Manage users, security and separate development and production environments from one console.",
	openGraph: {
		title: "AllAuth, Authentication for every app",
		description: "Branded authentication and identity management, in one place.",
		url: "https://allauth.co",
		type: "website",
		images: [{ url: "/og.png?v=allauth-1", width: 1200, height: 630, alt: "AllAuth" }],
	},
};

export default async function Page() {
	const requestHeaders = await headers();
	// Customer account portals retain their validated, environment-specific entry.
	if ([portalHeader, ...edgeHeaders].some((name) => requestHeaders.has(name))) {
		const session = await portalSession(requestHeaders);
		redirect(session ? "/account" : "/sign-in");
	}
	return <Homepage />;
}
