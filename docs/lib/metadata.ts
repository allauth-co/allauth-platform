import type { Metadata } from "next";

export function createMetadata(override: Metadata): Metadata {
	return {
		...override,
		metadataBase: baseUrl,
		openGraph: {
			title: override.title ?? undefined,
			description: override.description ?? undefined,
			url: baseUrl,
			images: "/og.png?v=allauth-1",
			siteName: "AllAuth Documentation",
			...override.openGraph,
		},
		twitter: {
			card: "summary_large_image",
			title: override.title ?? undefined,
			description: override.description ?? undefined,
			images: "/og.png?v=allauth-1",
			...override.twitter,
		},
		icons: {
			icon: [
				{ url: "/favicon/favicon.ico?v=allauth-1", sizes: "any" },
				{
					url: "/favicon/favicon-32x32.png?v=allauth-1",
					sizes: "32x32",
					type: "image/png",
				},
				{
					url: "/favicon/favicon-16x16.png?v=allauth-1",
					sizes: "16x16",
					type: "image/png",
				},
			],
			apple: "/favicon/apple-touch-icon.png?v=allauth-1",
		},
	};
}

const deploymentHost = process.env.VERCEL_ENV === "preview"
	? process.env.VERCEL_URL
	: process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL;

export const baseUrl = new URL(
	process.env.NEXT_PUBLIC_URL || (deploymentHost ? `https://${deploymentHost}` : "http://localhost:3000"),
);
