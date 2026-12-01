import { describe, expect, it } from "vitest";
import { apiResponse } from "../api";
import { httpError } from "../http-error";

describe("console commercial upgrade errors", () => {
	it("returns the authorised selected workspace's Billing URL without database details", async () => {
		const response = await apiResponse(async (selectWorkspace) => {
			selectWorkspace("workspace-a");
			throw { code: "PAA01", detail: "private-schema-and-query" };
		});
		expect(response.status).toBe(403);
		const body: unknown = await response.json();
		expect(body).toMatchObject({
			code: "ORGANIZATION_MEMBER_LIMIT_REACHED",
			upgradeUrl: "/admin/workspaces?workspace=workspace-a&tab=billing",
		});
		expect(JSON.stringify(body)).not.toContain("private-schema");
	});
	it("preserves existing ordinary authorisation failures", async () => {
		const response = await apiResponse(async () => {
			throw httpError("FORBIDDEN", { message: "Forbidden" });
		});
		expect(response.status).toBe(403);
		expect(await response.json()).toEqual({ error: "Forbidden" });
	});
});
