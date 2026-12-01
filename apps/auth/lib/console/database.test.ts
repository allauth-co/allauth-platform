import { createHmac } from "node:crypto";
import { vi } from "vitest";
import { requirePlatformDirectoryAdmin } from "../workspaces/authorization";

const database = vi.hoisted(() => ({ query: vi.fn() }));
vi.mock("../projects/registry", () => ({
	projectRegistryPool: () => database,
}));

import { describe, expect, it } from "vitest";
import { consoleBody } from "./database";

describe("bounded management input", () => {
	it("rejects malformed, non-JSON and streamed oversized bodies before mutations", async () => {
		const request = (body: string, type = "application/json") =>
			new Request("http://localhost/manage", {
				method: "POST",
				headers: { "content-type": type },
				body,
			});
		expect(await consoleBody(request('{"name":"Fixture"}'))).toEqual({
			name: "Fixture",
		});
		await expect(consoleBody(request("{"))).rejects.toMatchObject({
			statusCode: 400,
		});
		await expect(
			consoleBody(request("{}", "text/plain")),
		).rejects.toMatchObject({ statusCode: 400 });
		await expect(
			consoleBody(request(JSON.stringify({ name: "a".repeat(16_384) }))),
		).rejects.toMatchObject({ statusCode: 413 });
	});
});

it("checks the current platform role and verification for a previously signed cookie", async () => {
	const env = {
		ALLAUTH_AUTH_URL: "https://fixture.example",
		ALLAUTH_AUTH_SECRET: "synthetic-platform-session-signing-key",
	};
	const signature = createHmac("sha256", env.ALLAUTH_AUTH_SECRET)
		.update("fixture")
		.digest("base64");
	const headers = new Headers({
		cookie:
			"__Secure-better-auth.session_token=" +
			encodeURIComponent("fixture." + signature),
	});
	const row = {
		sessionId: "session",
		userId: "owner",
		emailVerified: true,
		role: "admin",
	};
	database.query.mockImplementation(async (sql: string) => {
		if (sql.includes('s.id AS "sessionId"')) return { rows: [row] };
		if (sql.includes("SELECT u.id,u.role"))
			return { rows: [{ id: row.userId, role: row.role }] };
		return { rows: [] };
	});
	expect((await requirePlatformDirectoryAdmin(headers, env)).user.id).toBe(
		"owner",
	);
	row.role = "user";
	await expect(
		requirePlatformDirectoryAdmin(headers, env),
	).rejects.toMatchObject({ statusCode: 403 });
	row.role = "admin";
	row.emailVerified = false;
	await expect(
		requirePlatformDirectoryAdmin(headers, env),
	).rejects.toMatchObject({ statusCode: 403 });
});
