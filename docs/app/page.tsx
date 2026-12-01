import Link from "next/link";

export default function HomePage() {
	return (
		<main
			id="main-content"
			className="mx-auto max-w-3xl space-y-9 px-6 pt-24 pb-16"
		>
			<header className="space-y-3">
				<h1 className="text-4xl font-semibold tracking-tight">
					AllAuth documentation
				</h1>
				<p className="text-muted-foreground">
					Connect an application, manage authentication, or run AllAuth on your
					own infrastructure.
				</p>
			</header>
			<nav aria-label="AllAuth guides">
				<ul className="space-y-4">
					<li>
						<Link
							className="underline underline-offset-4"
							href="https://allauth.co/sdk/quickstart"
						>
							React SDK quickstart
						</Link>
					</li>
					<li>
						<Link
							className="underline underline-offset-4"
							href="/docs/integrations/allauth-self-hosting"
						>
							Self-hosting guide
						</Link>
					</li>
					<li>
						<Link
							className="underline underline-offset-4"
							href="/docs/integrations/allauth-mcp"
						>
							MCP setup guide
						</Link>
					</li>
				</ul>
			</nav>
			<section className="space-y-2 border-t pt-6">
				<h2 className="text-xl font-semibold">Upstream framework reference</h2>
				<p className="text-muted-foreground">
					<Link
						className="underline underline-offset-4"
						href="/docs/introduction"
					>
						Better Auth framework documentation
					</Link>
				</p>
			</section>
		</main>
	);
}
