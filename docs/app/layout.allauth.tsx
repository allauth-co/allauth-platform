import Link from "next/link";
import type { ReactNode } from "react";
import { createMetadata } from "@/lib/metadata";
import "./public-docs.css";

export const metadata = createMetadata({
	title: { default: "AllAuth Documentation", template: "%s | AllAuth Documentation" },
	description: "Guides for integrating, managing and self-hosting AllAuth.",
	manifest: "/favicon/site.webmanifest?v=allauth-1",
});

export default function Layout({ children }: { children: ReactNode }) {
	return <html lang="en"><body>
		<header className="site-header">
			<Link href="/" className="wordmark"><img src="/brand/allauth-icon.svg" width="30" height="30" alt="" />AllAuth Docs</Link>
			<nav aria-label="Documentation navigation">
				<Link href="/">Guides</Link><Link href="/brand">Brand assets</Link><a href="https://allauth.co/sign-in">Sign in</a>
			</nav>
		</header>
		{children}
	</body></html>;
}
