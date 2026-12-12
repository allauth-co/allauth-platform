import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** Compare executed files with source independently of Vitest's test filters. */
export function verifyTestReport(report, expectedFiles) {
	assert.equal(report.success, true, "The test run failed.");
	assert.ok(report.numTotalTests > 0, "The test run was empty.");
	assert.equal(
		report.numPendingTests,
		0,
		"Tests were skipped. Check isolated fixture setup.",
	);
	assert.equal(report.numTodoTests, 0, "Unimplemented tests remain.");
	assert.equal(
		report.numPassedTests,
		report.numTotalTests,
		"Incomplete test results.",
	);
	assert.deepEqual(
		report.testResults.map(({ name }) => name).sort(),
		[...expectedFiles].sort(),
		"One or more test files were omitted or run more than once.",
	);
}

if (import.meta.main) {
	const app = fileURLToPath(new URL("../", import.meta.url));
	const [service, mcp] = process.argv.slice(2);
	for (const [report, roots] of [
		[service, ["components", "lib", "sdk", "sdk-js", "sdk-server", "workers"]],
		[mcp, ["mcp/src"]],
	]) {
		const files = globSync(
			roots.map((root) => `${app}${root}/**/*.test.{ts,tsx}`),
		);
		const result = JSON.parse(readFileSync(report, "utf8"));
		verifyTestReport(result, files);
		console.log(
			`Verified ${result.numTotalTests} passing tests across ${files.length} files.`,
		);
	}
}
