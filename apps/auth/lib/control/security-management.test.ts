import { expect, it } from "vitest";
import { controlSecurityManagementRepository } from "./security-management";

it("runs reports on one transaction client without overlapping queries", async () => {
	let pending = false;
	const report = controlSecurityManagementRepository({
		async query() {
			if (pending) throw new Error("Client is already executing a query");
			pending = true;
			await Promise.resolve();
			pending = false;
			return { rows: [] };
		},
	});
	const capabilities = {
		botChallenge: true,
		impossibleTravel: true,
		newDeviceNotifications: false,
		breachedPasswords: true,
	};
	expect(await report.report(capabilities)).toMatchObject({
		capabilities,
		stats: { blockedRequests: 0, last24hFailures: 0, activeRules: 0 },
	});
});
