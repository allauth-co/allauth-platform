import assert from "node:assert/strict";
import { test } from "node:test";
import { verifyTestReport } from "./verify-ci-tests.mjs";

const files = ["/app/a.test.ts", "/app/b.test.tsx"];
const complete = {
	success: true,
	numTotalTests: 4,
	numPassedTests: 4,
	numPendingTests: 0,
	numTodoTests: 0,
	testResults: files.map((name) => ({ name })),
};

test("CI accepts complete and passing service or MCP reports", () => {
	assert.doesNotThrow(() => verifyTestReport(complete, [...files].reverse()));
});

test("CI rejects omitted files, missing fixtures, incomplete assertions and failures", () => {
	for (const report of [
		{ ...complete, testResults: [{ name: files[0] }] },
		{ ...complete, numPendingTests: 1 },
		{ ...complete, numTodoTests: 1 },
		{ ...complete, numPassedTests: 2 },
		{ ...complete, success: false },
	])
		assert.throws(() => verifyTestReport(report, files));
});
