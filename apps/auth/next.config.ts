import path from "node:path";
import { fileURLToPath } from "node:url";
import { initOpenNextCloudflareForDev } from "@opennextjs/cloudflare";
import type { NextConfig } from "next";
import { PHASE_DEVELOPMENT_SERVER } from "next/constants";

const appDirectory = path.dirname(fileURLToPath(import.meta.url));

const nextConfig: NextConfig = {
	output: "standalone",
	typescript: { tsconfigPath: "tsconfig.service.json" },
	// The hosted gateway signs the original path and query, including Next's RSC query.
	skipProxyUrlNormalize: true,
	// Keep the standalone server at apps/auth so Railway and self-hosted images share one layout.
	outputFileTracingRoot: path.resolve(appDirectory, "../.."),
	outputFileTracingIncludes: {
		"/api/health": ["./migrations/*.sql"],
		"/api/admin/projects": ["./migrations/*.sql"],
	},
	async rewrites() {
		return [
			{ source: "/_og.png", destination: "/og.png" },
			{ source: "/__og.png", destination: "/og.png" },
		];
	},
	images: { unoptimized: true },
};

export default async function configuration(phase: string) {
	if (phase === PHASE_DEVELOPMENT_SERVER && process.env.AUTH_RUNTIME !== "node")
		await initOpenNextCloudflareForDev();
	return nextConfig;
}
