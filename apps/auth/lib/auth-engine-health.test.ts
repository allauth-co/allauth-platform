import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GET } from "../app/api/health/route";

const state = vi.hoisted(() => ({ inventory: vi.fn(), verify: vi.fn() }));
const directory = new URL("../migrations/", import.meta.url);
const latest = readdirSync(directory)
	.filter((name) => name.endsWith(".sql"))
	.sort()
	.at(-1)!;
const checksum = createHash("sha256")
	.update(readFileSync(new URL(latest, directory)))
	.digest("hex");
vi.mock("pg", () => ({
	Pool: vi.fn(function () {
		return { query: async () => ({ rows: [{ checksum }] }) };
	}),
}));
vi.mock("../scripts/auth-engine-inventory.mjs", () => ({
	readAuthEngineInventory: state.inventory,
}));
vi.mock("./projects/project-engine-internal-readiness", () => ({
	verifyProjectEngineReadiness: state.verify,
}));
beforeEach(() => {
	vi.spyOn(process, "cwd").mockReturnValue(
		fileURLToPath(new URL("../", import.meta.url)),
	);
	vi.stubEnv("BETTER_AUTH_SECRET", "synthetic-release-health-secret-over-32");
	vi.stubEnv("DATABASE_URL", "postgresql://fixture.local/unused");
	vi.stubEnv("ALLAUTH_AUTH_SECRET", "synthetic-release-health-secret-over-32");
	vi.stubEnv(
		"SCIM_CREDENTIAL_HASH_SECRET",
		"synthetic-release-health-scim-secret-over-32",
	);
});
afterEach(() => {
	vi.unstubAllEnvs();
	vi.restoreAllMocks();
	vi.resetAllMocks();
});

it("requires all writers before reporting ready and permits a prepared offline upgrade check", async () => {
	state.inventory.mockResolvedValue({
		allWritersOnAllAuth: false,
		projects: [{ id: "realm", prepared: true }],
		unmatchedSelections: [],
	});
	expect(
		(await GET(new Request("https://issuer.example/api/health"))).status,
	).toBe(503);
	const preparation = await GET(
		new Request("https://issuer.example/api/health?prepare=allauth"),
	);
	expect(await preparation.json()).toEqual({ status: "prepared" });
	expect(state.verify).toHaveBeenCalledWith(expect.anything(), {}, ["realm"]);
	state.inventory.mockResolvedValue({
		allWritersOnAllAuth: true,
		projects: [{ id: "realm", prepared: true }],
		unmatchedSelections: [],
	});
	expect(
		await (await GET(new Request("https://issuer.example/api/health"))).json(),
	).toEqual({ status: "ok" });
});
it("refuses a missing or incompatible project even in preparation mode", async () => {
	const url = "https://issuer.example/api/health?prepare=allauth";
	state.inventory.mockResolvedValue({
		allWritersOnAllAuth: false,
		projects: [{ id: "realm", prepared: false }],
		unmatchedSelections: [],
	});
	expect((await GET(new Request(url))).status).toBe(503);
	expect(state.verify).not.toHaveBeenCalled();
	state.inventory.mockResolvedValue({
		allWritersOnAllAuth: true,
		projects: [{ id: "realm", prepared: true }],
		unmatchedSelections: [],
	});
	state.verify.mockRejectedValue(new Error("unsupported stored configuration"));
	expect((await GET(new Request(url))).status).toBe(503);
});
