import { describe, expect, it, vi } from "vitest";
import { platformMfaDestination } from "./platform-session-issuance";
import {
	readSignedProjectIssuerQuery,
	signProjectIssuerQuery,
} from "./projects/owned-project-issuer-authorization-query";

const issuer = "https://issuer.fixture.example";
const secret = "fixture-mfa-continuation-signing-secret";
const callback = (path: string) => new URL(path, issuer);

describe("platform MFA browser continuations", () => {
	it("preserves the exact signed OAuth query from the primary credential", () => {
		const signed = signProjectIssuerQuery(
			new URLSearchParams({ client_id: "app", state: "one + two" }),
			secret,
		);
		const url = callback("/oauth2/continue?" + signed);
		for (const providerRoundTrip of [true, false])
			expect(
				platformMfaDestination(
					url,
					issuer,
					secret,
					providerRoundTrip,
				).searchParams.toString(),
			).toBe(signed.toString());
	});

	it("renews a recently expired provider-bound query only on a verified provider return", () => {
		const now = Date.now();
		const time = vi.spyOn(Date, "now").mockReturnValue(now - 90_000);
		try {
			const signed = signProjectIssuerQuery(
				new URLSearchParams({ client_id: "app" }),
				secret,
			);
			time.mockReturnValue(now);
			const url = callback("/oauth2/continue?" + signed);
			expect(platformMfaDestination(url, issuer, secret).search).toBe("");
			const renewed = platformMfaDestination(
				url,
				issuer,
				secret,
				true,
			).searchParams;
			expect(
				readSignedProjectIssuerQuery(renewed.toString(), secret)?.params.get(
					"client_id",
				),
			).toBe("app");
		} finally {
			time.mockRestore();
		}
	});

	it("keeps allowed console destinations and ignores untrusted return paths", () => {
		expect(
			platformMfaDestination(
				callback("/console?tab=organization"),
				issuer,
				secret,
			).searchParams.get("callbackUrl"),
		).toBe("/console?tab=organization");
		for (const path of [
			"/admin/users",
			"/console/child",
			"/console#section",
			"https://other.example/account",
			"/oauth2/continue?sig=unknown",
		])
			expect(platformMfaDestination(callback(path), issuer, secret).href).toBe(
				issuer + "/two-factor",
			);
	});
});
