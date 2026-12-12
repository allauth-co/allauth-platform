import { describe, expect, it, vi } from "vitest";
import {
	coarseLocation,
	impossibleTravel,
	registrationCountry,
	travelConfigured,
} from "./travel";

const sydney = { latitude: -34, longitude: 151, radius: 30 };
const london = { latitude: 52, longitude: 0, radius: 30 };
const hour = 3_600_000;

describe("opt-in local impossible-travel monitoring", () => {
	it("does not infer a registration country when the local database is unavailable", async () => {
		expect(
			await registrationCountry(
				{ ALLAUTH_GEOIP_DATABASE: "/missing/fixture.mmdb" },
				"192.0.2.5",
			),
		).toBeNull();
		expect(await registrationCountry({}, "invalid")).toBeNull();
	});
	it("rounds positions before storage and rejects uncertain or invalid results", () => {
		expect(
			coarseLocation({
				latitude: -33.87,
				longitude: 151.21,
				accuracy_radius: 30,
			}),
		).toEqual(sydney);
		for (const invalid of [
			undefined,
			{},
			{ latitude: 93, longitude: 55, accuracy_radius: 1 },
			{ latitude: 35, longitude: 13, accuracy_radius: 500 },
		])
			expect(coarseLocation(invalid)).toBeNull();
	});
	it("ignores nearby, stale and plausible movement including across the date line", () => {
		expect(impossibleTravel(sydney, london, hour)).toBe(true);
		expect(impossibleTravel(sydney, london, 19 * hour)).toBe(false);
		expect(impossibleTravel(sydney, london, 25 * hour)).toBe(false);
		expect(impossibleTravel(sydney, london, -1)).toBe(false);
		expect(impossibleTravel(sydney, { ...sydney, latitude: -33 }, 300)).toBe(
			false,
		);
		expect(
			impossibleTravel(
				{ ...sydney, longitude: 179 },
				{ ...sydney, longitude: -179 },
				50,
			),
		).toBe(false);
	});
	it("reports a missing local database as unavailable without external requests", async () => {
		const send = vi.spyOn(globalThis, "fetch");
		try {
			expect(await travelConfigured({ ALLAUTH_GEOIP_DATABASE: "" })).toBe(
				false,
			);
			expect(
				await travelConfigured({
					ALLAUTH_GEOIP_DATABASE: "/missing/fixture.mmdb",
				}),
			).toBe(false);
			expect(send).not.toHaveBeenCalled();
		} finally {
			send.mockRestore();
		}
	});
});
