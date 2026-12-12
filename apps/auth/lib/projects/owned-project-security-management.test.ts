import { describe, expect, it, vi } from "vitest";
import { platformCredentialRealm } from "./credential-realm";
import { createOwnedProjectSecurityManagement } from "./owned-project-security-management";

vi.mock("./owned-project-admin-authority", () => ({
	lockOwnedProjectWorkspaceAdministrator: async () => true,
}));
vi.mock("../control/security-management", async (importOriginal) => ({
	...(await importOriginal<object>()),
	controlSecurityManagementRepository: () => ({
		report: (capabilities: unknown) => ({ capabilities }),
	}),
}));

/** @see ../../PLUGINS.md */
describe("Security page capability reporting", () => {
	it.each([
		true,
		false,
	])("reflects the selected engine password safety capability %s", async (breachedPasswords) => {
		const origin = "https://auth.example";
		const store = {
			transaction: (run: (client: object) => Promise<Response>) => run({}),
		};
		const management = createOwnedProjectSecurityManagement({
			store: store as unknown as Parameters<
				typeof createOwnedProjectSecurityManagement
			>[0]["store"],
			project: platformCredentialRealm,
			origin,
			basePath: "/api/auth",
			platformOrigin: origin,
			readWorkspacePrincipal: async () => ({
				user: {
					id: "user",
					name: "User",
					email: "user@example.test",
					emailVerified: true,
				},
				session: { id: "session", userId: "user" },
			}),
			readBody: async () => undefined,
			trustedIP: () => null,
			newDeviceNotifications: true,
			breachedPasswords,
		});
		const response = await management(
			new Request(origin + "/api/auth/control/security"),
			"/control/security",
		);
		expect(await response?.json()).toMatchObject({
			capabilities: { breachedPasswords },
		});
	});
});
