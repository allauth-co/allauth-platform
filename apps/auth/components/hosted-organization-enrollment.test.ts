import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { hostedSdkBasePath } from "@/lib/domains/hosted-sdk-policy";
import { OrganizationPolicy } from "./console/organization-policy";
import { OrganizationOffers } from "./hosted-organization-enrollment";

it("renders the correct consent action for the selected hosted session only", () => {
	const client = new QueryClient();
	const view = (sessionId: string) =>
		renderToStaticMarkup(
			createElement(
				QueryClientProvider,
				{ client },
				createElement(OrganizationOffers, {
					sessionId,
					refresh: async () => {},
				}),
			),
		);
	const seed = (mode: string, pending = false) =>
		client.setQueryData(
			["organization-offers", hostedSdkBasePath, "verified"],
			{ offers: [{ organizationId: "test", name: "Acme", mode, pending }] },
		);
	seed("invitation");
	expect(view("verified")).toContain("Accept invitation");
	expect(view("different")).not.toContain("Acme");
	seed("suggestion");
	expect(view("verified")).toContain("Request to join");
	expect(view("verified")).toContain("will see your verified email");
	seed("suggestion", true);
	expect(view("verified")).toContain("Withdraw request");
	client.clear();
});

it("keeps workspace-only policy details behind an explicit editor action", () => {
	const result = renderToStaticMarkup(
		createElement(OrganizationPolicy, {
			project: "dev",
			organizationId: "test",
		}),
	);
	expect(result).toContain("Edit organization policies");
	expect(result).not.toContain("privateMetadata");
});
