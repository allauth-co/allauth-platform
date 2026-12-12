/** Project integration tests run on CI's disposable cluster or a separate loopback-only task fixture. */
export function projectPostgresFixture(record: {
	container: string;
	DATABASE_URL: string;
}): URL {
	const url = new URL(record.DATABASE_URL);
	const isolated =
		record.container === "allauth-production-test-20261007" &&
		url.port === "55445";
	const tasks =
		record.container === "allauth-tasks-test" &&
		url.port === "55485" &&
		url.pathname === "/allauth" &&
		url.username === "allauth";
	if (
		url.hostname !== "127.0.0.1" ||
		!["postgresql:", "postgres:"].includes(url.protocol) ||
		url.search ||
		!(isolated || tasks)
	) {
		throw new Error(
			"Project compatibility requires disposable loopback PostgreSQL.",
		);
	}
	return url;
}
