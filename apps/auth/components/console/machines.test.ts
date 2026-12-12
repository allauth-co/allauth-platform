import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { Machines } from "./machines";

it("shows opt-in and audience grant controls in the selected project only", () => {
	const client = new QueryClient();
	const key = ["machine-identities", "dev"];
	const view = (project: string) =>
		renderToStaticMarkup(
			createElement(
				QueryClientProvider,
				{ client },
				createElement(Machines, { project }),
			),
		);
	const limits = {
		perOrganization: 20,
		tokensPerMachine: 1000,
		perProject: 50,
	};
	client.setQueryData(key, {
		enabled: false,
		limits,
		machines: [],
		grants: [],
	});
	expect(view("dev")).toContain("Enable machine identities");
	expect(view("dev")).not.toContain("Create machine");
	client.setQueryData(key, {
		enabled: true,
		limits,
		machines: ["Invoicing", "Reports"].map((name, id) => ({
			name,
			id: String(id),
			version: 1,
			organizationScopes: [],
			expiresAt: "2030-01-01",
		})),
		grants: [{ machineId: "0", audience: "1", scopes: ["reports:read"] }],
	});
	const rendered = view("dev");
	for (const label of [
		"Create machine",
		"Rotate key",
		"Revoke",
		"Receiving machine",
		"reports:read",
		"Withdraw grant",
	])
		expect(rendered).toContain(label);
	expect(rendered).not.toMatch(/aamk_|keyHash/);
	expect(view("prod")).not.toContain("Invoicing");
	client.clear();
});
