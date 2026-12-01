import assert from "node:assert/strict";
import { test } from "node:test";
import { logDeploymentAuthReceipt } from "./deployment-auth-receipt.mjs";

const project = "00000000-0000-4000-8000-000000000001";
const unmatched = "00000000-0000-4000-8000-000000000002";
const settings = {
	ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({ [unmatched]: 3 }),
};

function fakeDatabase(policyRows, projects = []) {
	return {
		async query(sql) {
			assert.doesNotMatch(sql, /\b(INSERT|UPDATE|DELETE)\b/i);
			if (sql.includes('public."allauthAuthConfiguration"')) {
				assert.match(sql, /sessionExpiresInSeconds/);
				assert.match(sql, /id\s*=\s*'platform'/);
				return { rows: policyRows };
			}
			assert.match(sql, /allauthPlatformIssuerWriter/);
			return { rows: [{ platform: { writer: "allauth", revision: 3 }, projects }] };
		},
	};
}

function capture() {
	const lines = [];
	return { lines, logger: { info: (line) => lines.push(line), warn: (line) => lines.push(line) } };
}

test("reports only fixed writer counts and platform session policy, without identifiers", async () => {
	const { lines, logger } = capture();
	const projects = [
		{ id: project, environment: "production", scope: "production", fenced: true, writer: "allauth", revision: 2 },
		{ id: "private-development-project", environment: "development", scope: null, fenced: false, writer: "legacy", revision: 0 },
	];
	await logDeploymentAuthReceipt(fakeDatabase([{ lifetime: 1800 }], projects), settings, logger);
	assert.equal(lines.length, 1);
	assert.deepEqual(JSON.parse(lines[0]), {
		event: "allauth.deployment.auth-inventory",
		platform: { writer: "allauth", revision: 3 },
		projectWriters: {
			production: { allauth: 0, legacy: 0, unavailable: 1 },
			development: { allauth: 0, legacy: 1, unavailable: 0 },
		},
		unavailableProjects: 1,
		unmatchedSelections: 1,
		platformDeviceSessionLifetimeSeconds: 1800,
	});
	assert.doesNotMatch(lines[0], /00000000-|private-development-project/);
});

test("uses the default device lifetime only when the platform has no stored policy", async () => {
	const { lines, logger } = capture();
	await logDeploymentAuthReceipt(fakeDatabase([]), {}, logger);
	assert.equal(JSON.parse(lines[0]).platformDeviceSessionLifetimeSeconds, 604800);
	for (const lifetime of [null, "1800", 5, 3000000]) {
		const result = capture();
		await logDeploymentAuthReceipt(fakeDatabase([{ lifetime }]), {}, result.logger);
		assert.equal(JSON.parse(result.lines[0]).platformDeviceSessionLifetimeSeconds, null);
	}
});

test("a database error emits a fixed diagnostic and allows deployment to continue", async () => {
	const { lines, logger } = capture();
	const unavailable = { query: async () => { throw new Error("private db host or credential"); } };
	await assert.doesNotReject(logDeploymentAuthReceipt(unavailable, {}, logger));
	assert.deepEqual(lines, ['{"event":"allauth.deployment.auth-inventory","status":"unavailable"}']);
});
