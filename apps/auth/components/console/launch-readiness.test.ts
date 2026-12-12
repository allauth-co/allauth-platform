import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { oauthPresets } from "@/lib/managed/oauth-presets";
import { LaunchReadiness } from "./launch-readiness";
import { ProviderFields } from "./oauth-integrations";

it("offers presets only for the initial link, preserves the fixed issuer and leaves secret rotation empty", () => {
	const settings = {
		enabled: false,
		version: 0,
		hasSecret: false,
		popup: false,
		previews: [],
		issuer: undefined,
		label: undefined,
		clientId: undefined,
	};
	const initial = renderToStaticMarkup(
		createElement(ProviderFields, { settings }),
	);
	expect(initial).toContain("Custom OpenID Connect");
	for (const preset of oauthPresets) {
		expect(initial).toContain(preset.issuer);
		const linked = renderToStaticMarkup(
			createElement(ProviderFields, {
				settings: {
					...settings,
					hasSecret: true,
					issuer: preset.issuer,
					clientId: "existing-id",
					label: "Existing account",
				},
			}),
		);
		expect(linked).toContain(preset.docs);
		expect(linked).not.toContain("<select");
		expect(linked).toContain("Leave blank to keep the stored secret");
		expect(linked).toContain("Existing account");
		expect(linked.match(/readOnly/g)).toHaveLength(2);
	}
});

it("keeps project review links in the current scope and routes platform integrations separately", () => {
	const checks = [
		{
			id: "origins",
			label: "Origins",
			ready: true,
			action: "Change origins",
			area: "setup-guide" as const,
		},
		{
			id: "sms",
			label: "Phone sign-in",
			ready: false,
			action: "Check allowance",
			area: "integrations" as const,
		},
	];
	const development = renderToStaticMarkup(
		createElement(LaunchReadiness, {
			checks,
			scope: "?project=one&workspace=alpha",
			environment: "development",
		}),
	);
	expect(development).toContain("1 of 2 checks passed");
	expect(development).toContain("Repeat these checks in Production");
	expect(development).toContain(
		"/admin/integrations?project=one&amp;workspace=alpha",
	);
	expect(development).toContain("Check allowance");
	expect(development).not.toContain("Change origins");
	const platform = renderToStaticMarkup(
		createElement(LaunchReadiness, { checks, scope: "" }),
	);
	expect(platform).toContain("/admin/platform/services");
	expect(platform).not.toContain("project=");
});
