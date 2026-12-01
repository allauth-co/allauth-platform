import { authPolicyRepository } from "../auth-policy/storage";
import type { AuthEnvironment } from "../configuration";
import { createPlatformIssuerSessionReader } from "../platform-issuer-session";
import type { ProjectPlatformAuthority } from "./owned-project-runtime-factory";
import { projectRegistryPool } from "./registry";

/** Use the live platform cookie for project workspace access and retain broker factor compatibility. */
export function createProjectPlatformAuthority(
	env: AuthEnvironment,
): ProjectPlatformAuthority {
	return {
		async readPrincipal(headers) {
			if (headers.has("authorization") || !headers.has("cookie")) return null;
			const database = projectRegistryPool(env);
			const current = await createPlatformIssuerSessionReader(env)(
				headers,
				database,
			);
			if (!current) return null;
			const { session, user } = current;
			if (
				!session.impersonatedBy &&
				(!user.twoFactorEnabled || !user.emailVerified)
			) {
				const { policy } =
					await authPolicyRepository(database).read("platform");
				if (policy.mfaMode === "required") return null;
			}
			return {
				session: {
					id: session.id,
					userId: session.userId,
					impersonatedBy: session.impersonatedBy ?? undefined,
				},
				user: {
					id: user.id,
					name: user.name,
					email: user.email,
					emailVerified: user.emailVerified,
					role: user.role ?? undefined,
					banned: user.banned ?? undefined,
				},
			};
		},
		async verifyBrokerFactor(...input) {
			const { legacyProjectPlatformAuthority } = await import(
				"./legacy-project-platform-authority"
			);
			return legacyProjectPlatformAuthority.verifyBrokerFactor(...input);
		},
	};
}
