import { expect, it } from "vitest";
import { readConsoleUserMetadata } from "./users";

function patch(body: unknown) {
	return new Request("https://auth.example/api/admin/users/one/metadata", {
		method: "PATCH",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(body),
	});
}

/** @see ../../../../docs/content/docs/integrations/allauth-clerk-import.mdx */
it("retains server ownership of migration provenance across user metadata edits", async () => {
	await expect(
		readConsoleUserMetadata(
			patch({ privateMetadata: { allauthClerkMigration: null } }),
		),
	).rejects.toThrow();
	const metadata = { privateMetadata: { nested: { values: [1, true, null] } } };
	await expect(readConsoleUserMetadata(patch(metadata))).resolves.toEqual(
		metadata,
	);
	await expect(
		readConsoleUserMetadata(patch({ role: "admin" })),
	).rejects.toThrow();
	await expect(readConsoleUserMetadata(patch({}))).rejects.toThrow();
});

it("limits the streamed metadata body before parsing, while permitting large valid edits", async () => {
	const metadata = { publicMetadata: { note: "x".repeat(60_000) } };
	await expect(readConsoleUserMetadata(patch(metadata))).resolves.toEqual(
		metadata,
	);
	const padded = new Request(
		"https://auth.example/api/admin/users/one/metadata",
		{
			method: "PATCH",
			headers: { "content-type": "application/json" },
			body: " ".repeat(300_000) + '{"publicMetadata":{}}',
		},
	);
	await expect(readConsoleUserMetadata(padded)).rejects.toMatchObject({
		statusCode: 413,
	});
});
