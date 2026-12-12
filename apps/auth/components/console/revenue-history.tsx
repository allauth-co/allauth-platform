"use client";

import { useQuery } from "@tanstack/react-query";
import { createControlRequest } from "@/components/control/api";
import { controlQueryScope } from "@/components/control/helpers";
import type { RevenueHistory } from "@/lib/control/revenue-history";
import { StateMessage } from "./common";

const states = {
	unsupported:
		"Revenue is unavailable for this billing source. Only Stripe subscription payments linked to this environment can be reported.",
	disabled:
		"Reporting is off. A workspace owner can enable Stripe receipts and refunds in customer billing settings.",
	waiting:
		"No verified receipts or successful refunds were recorded for these dates. Check the webhook delivery history if payments are missing.",
	incomplete:
		"Totals are unavailable while reconciliation is incomplete. Check Stripe for failed deliveries and retry them.",
	observed: "",
};

/** Format integer strings without rounding through a JavaScript floating-point total. */
export function receiptAmount(currency: string, amount: string) {
	const digits = ["ISK", "UGX"].includes(currency)
		? 2
		: currency === "MGA"
			? 0
			: (new Intl.NumberFormat("en-US", {
					style: "currency",
					currency,
				}).resolvedOptions().maximumFractionDigits ?? 2);
	const negative = amount.startsWith("-");
	const parts = (negative ? amount.slice(1) : amount).padStart(digits + 1, "0");
	const integer = digits ? parts.slice(0, -digits) : parts;
	return (
		(negative ? "−" : "") +
		BigInt(integer).toLocaleString("en-US") +
		(digits ? "." + parts.slice(-digits) : "")
	);
}

/** Project-level cash receipts are independent of subscription entitlements and actor analytics. */
export function RevenueTable({
	project,
	from,
	to,
}: {
	project: string;
	from: string;
	to: string;
}) {
	const request = createControlRequest(project);
	const query = useQuery({
		queryKey: [...controlQueryScope(project), "revenue", from, to],
		queryFn: ({ signal }) =>
			request<RevenueHistory>(
				"analytics/history?" +
					new URLSearchParams({ report: "revenue", from, to }),
				{ signal },
			),
		retry: false,
	});
	const data = query.isError ? undefined : query.data;
	return (
		<section className="console-card mt-5">
			<div className="console-card-heading">
				<div>
					<h2>Subscription receipts {data?.live === false && "· Test mode"}</h2>
					<p>
						All billing accounts in this environment · {from} to {to} UTC
						{to === new Date().toISOString().slice(0, 10) &&
							" · Today is in progress"}
					</p>
				</div>
			</div>
			<StateMessage loading={query.isPending} error={query.error} />
			{data && (
				<div className="console-card-body space-y-3">
					{data.status !== "observed" && (
						<p className="text-sm">{states[data.status]}</p>
					)}
					{data.enabledAt && (
						<p className="text-xs text-muted-foreground">
							Reporting started {data.enabledAt.replace("T", " ")}
							{data.lastCheckedAt &&
								" · Last verified update " +
									data.lastCheckedAt.replace("T", " ")}
						</p>
					)}
					{data.status === "observed" && (
						<>
							<div className="console-table-wrap">
								<table className="console-table tabular-nums">
									<caption className="sr-only">
										Verified Stripe receipts by payment currency
									</caption>
									<thead>
										<tr>
											<th scope="col">Currency</th>
											<th scope="col">Payments</th>
											<th scope="col">Gross</th>
											<th scope="col">Refunds</th>
											<th scope="col">Refunded</th>
											<th scope="col">Net receipts</th>
										</tr>
									</thead>
									<tbody>
										{data.currencies.map((row) => (
											<tr key={row.currency}>
												<th scope="row">{row.currency}</th>
												<td>{row.payments.toLocaleString()}</td>
												<td>{receiptAmount(row.currency, row.gross)}</td>
												<td>{row.refunds.toLocaleString()}</td>
												<td>{receiptAmount(row.currency, row.refunded)}</td>
												<td>
													<strong>
														{receiptAmount(row.currency, row.net)}
													</strong>
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
							<p className="text-xs text-muted-foreground">
								Recorded Stripe payments use their paid date. Successful refunds
								use their creation date. Net receipts subtract refunds only.
								Fees, disputes and accruals are excluded. Missing webhook
								deliveries can leave gaps.
							</p>
						</>
					)}
					{data.pendingRefunds > 0 && (
						<p className="text-xs">
							Pending refunds across the reporting period are excluded (
							{data.pendingRefunds}).
						</p>
					)}
				</div>
			)}
		</section>
	);
}
