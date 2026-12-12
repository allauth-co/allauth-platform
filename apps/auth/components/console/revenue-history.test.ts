import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { RevenueTable, receiptAmount } from "./revenue-history";

it("formats Stripe minor units without rounding large totals or fractional refunds", () => {
	expect(receiptAmount("USD", "100000000000000000001")).toBe(
		"1,000,000,000,000,000,000.01",
	);
	expect(receiptAmount("JPY", "1200")).toBe("1,200");
	expect(receiptAmount("ISK", "500")).toBe("5.00");
	expect(receiptAmount("UGX", "700")).toBe("7.00");
	expect(receiptAmount("USD", "-9")).toBe("−0.09");
});
it("labels test data, hides unavailable totals and never reuses another environment’s results", () => {
	const client = new QueryClient();
	const from = "2024-01-01",
		to = "2024-01-31";
	const key = ["control", "alpha", "revenue", from, to];
	const view = (project = "alpha") =>
		renderToStaticMarkup(
			createElement(
				QueryClientProvider,
				{ client },
				createElement(RevenueTable, { project, from, to }),
			),
		);
	const model = {
		from,
		to,
		live: false,
		enabledAt: "2024-01-01T00:00:00Z",
		status: "observed",
		pendingRefunds: 1,
		currencies: [
			{
				currency: "USD",
				payments: 1,
				refunds: 1,
				gross: "10000",
				refunded: "555",
				net: "9445",
			},
		],
	};
	client.setQueryData(key, model);
	const observed = view();
	for (const text of [
		"Test mode",
		"USD",
		"100.00",
		"5.55",
		"94.45",
		"Pending refunds",
		"2024-01-31 UTC",
	])
		expect(observed).toContain(text);
	expect(view("other")).not.toContain("94.45");
	for (const status of ["disabled", "waiting", "incomplete", "unsupported"]) {
		client.setQueryData(key, { ...model, status });
		expect(view()).not.toContain("<table");
	}
	client.clear();
});
