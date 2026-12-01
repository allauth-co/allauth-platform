import { getCloudflareContext } from "@opennextjs/cloudflare";
import type { AuthEnvironment } from "./configuration";
import { isNodeRuntime } from "./runtime";

/** Resolve the platform environment without opening an authentication engine. */
export async function getAuthEnvironment(): Promise<AuthEnvironment> {
	if (isNodeRuntime()) return process.env as AuthEnvironment;
	// Synchronous lookup uses only an existing Worker context; it never starts Wrangler in Node.
	try {
		return getCloudflareContext().env as unknown as AuthEnvironment;
	} catch {
		return process.env as AuthEnvironment;
	}
}
