import { RootProvider } from "fumadocs-ui/provider/next";
import type { Metadata } from "next";
import { createMetadata } from "@/lib/metadata";

const description = "Archived articles from the upstream framework project.";

export const metadata: Metadata = createMetadata({
	title: "Blog",
	description,
	openGraph: {
		url: "/blog",
		title: "Blog - Better Auth",
		description,
		images: ["/og.png"],
	},
	twitter: {
		images: ["/og.png"],
		title: "Blog - Better Auth",
		description,
	},
	alternates: {
		types: {
			"application/rss+xml": [
				{
					title: "Better Auth Blog",
					url: "/blog/rss.xml",
				},
			],
		},
	},
});

export default function BlogLayout({
	children,
}: {
	children: React.ReactNode;
}) {
	return (
		<RootProvider theme={{ enabled: false }}>
			<div className="relative flex min-h-screen flex-col">
				<main className="flex-1">{children}</main>
			</div>
		</RootProvider>
	);
}
