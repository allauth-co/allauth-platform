/** @type {import("next").NextConfig} */
const nextConfig = {
	// Keep archived framework routes, APIs and metadata out of the AllAuth build.
	pageExtensions: ["allauth.tsx", "allauth.ts"],
	typescript: { tsconfigPath: "./tsconfig.public.json" },
	async rewrites() {
		const guide = "/docs/integrations/:guide(allauth-[a-z0-9-]+)";
		const destination = "/llms.mdx/docs/integrations/:guide";
		return {
			beforeFiles: [
				{ source: guide + ".md", destination },
				{ source: guide + ".mdx", destination },
				{ source: guide, has: [{ type: "header", key: "accept", value: "text/markdown(,.*)?" }], destination },
			],
		};
	},
	async redirects() {
		return [
			{ source: "/docs", destination: "/", permanent: false },
			{ source: "/dashboard/:path*", destination: "https://allauth.co/console", permanent: true },
			{ source: "/pricing", destination: "https://allauth.co/pricing", permanent: true },
			{ source: "/changelog", destination: "https://allauth.co/releases", permanent: true },
			{ source: "/privacy", destination: "https://allauth.co/privacy", permanent: true },
			{ source: "/legal/privacy", destination: "https://allauth.co/privacy", permanent: true },
			{ source: "/branding/better-auth-brand-assets.zip", destination: "/brand/allauth-brand-assets.zip", permanent: true },
		];
	},
};

export default nextConfig;
