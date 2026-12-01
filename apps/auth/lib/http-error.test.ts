import { describe, expect, it } from "vitest";
import { apiResponse } from "./api";
import { httpError, isHttpError } from "./http-error";

describe("public HTTP errors", () => {
	it("preserves numeric status, public message and structured details", async () => {
		const error = httpError("CONFLICT", {
			message: "The record changed.",
			code: "VERSION_CONFLICT",
		});
		expect(isHttpError(error)).toBe(true);
		expect(error).toMatchObject({
			statusCode: 409,
			body: { code: "VERSION_CONFLICT" },
		});
		const response = await apiResponse(async () => {
			throw error;
		});
		expect(response.status).toBe(409);
		expect(await response.json()).toEqual({ error: "The record changed." });
	});
	it("keeps arbitrary database and provider errors private", async () => {
		const error = Object.assign(new Error("private"), {
			name: "APIError",
			statusCode: 401,
			body: { message: "private" },
		});
		expect(isHttpError(error)).toBe(false);
		const response = await apiResponse(async () => {
			throw error;
		});
		expect(response.status).toBe(500);
		expect(await response.text()).not.toContain("private");
	});
});
