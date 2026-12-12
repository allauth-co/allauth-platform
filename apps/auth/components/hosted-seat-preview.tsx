"use client";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import * as z from "zod";
import { receiptAmount } from "@/lib/tenant-billing/amount";
import { createTenantBillingClient } from "@/sdk/tenant-billing";

const quote = z.strictObject({
	mode: z.literal("test"),
	previousSeats: z.int().positive(),
	targetSeats: z.int().positive(),
	effectiveAt: z.iso.datetime(),
	currency: z.string().regex(/^[a-z]{3}$/),
	amountDueMinor: z.int().nonnegative(),
});

/** Only the selected organisation's owner can request a simulated immediate invoice. */
export function HostedSeatPreview({
	userId,
	organizationId,
	basePath,
}: {
	userId: string;
	organizationId: string;
	basePath: string;
}) {
	const state = useQuery({
		queryKey: ["seat-preview-access", userId, organizationId, basePath],
		queryFn: () =>
			createTenantBillingClient(basePath).state({ organizationId }),
		retry: false,
		gcTime: 0,
	});
	const [result, show] = useState<z.infer<typeof quote>>();
	const [failed, setFailed] = useState(false);
	const [busy, setBusy] = useState(false);
	const data = state.data;
	if (
		!data?.enabled ||
		!data.canManage ||
		state.isError ||
		state.isFetching ||
		!("canPreviewSeats" in data) ||
		data.canPreviewSeats !== true
	)
		return null;
	async function preview() {
		show(undefined);
		setFailed(false);
		setBusy(true);
		try {
			const response = await fetch(
				basePath.replace(/\/$/, "") + "/sdk/tenant-billing",
				{
					method: "POST",
					cache: "no-store",
					credentials: "same-origin",
					redirect: "error",
					headers: {
						"content-type": "application/json",
						accept: "application/json",
					},
					body: JSON.stringify({ action: "previewSeats", organizationId }),
				},
			);
			if (!response.ok) throw new Error();
			show(quote.parse(await response.json()));
		} catch {
			setFailed(true);
		} finally {
			setBusy(false);
		}
	}
	return (
		<section
			className="allauth allauth-stack allauth-profile-section"
			aria-label="Sandbox seat estimate"
		>
			<h3>Preview additional seats</h3>
			<p className="allauth-muted">
				Estimate a Stripe test invoice for current members. This preview makes
				no changes.
			</p>
			<button
				type="button"
				className="allauth-secondary"
				disabled={busy}
				onClick={() => void preview()}
			>
				{busy ? "Calculating…" : "Preview test invoice"}
			</button>
			{result && (
				<div role="status">
					<p>
						{result.previousSeats} to {result.targetSeats} seats ·{" "}
						{result.currency.toUpperCase()}{" "}
						{receiptAmount(
							result.currency.toUpperCase(),
							String(result.amountDueMinor),
						)}{" "}
						estimated due
					</p>
					<p>
						Effective {new Date(result.effectiveAt).toUTCString()} with
						immediate invoicing. Credits and other invoice items can affect this
						total. Review the final amount in Stripe. Access requires
						reconciliation.
					</p>
				</div>
			)}
			{failed && (
				<p role="alert">
					Estimate unavailable. Refresh billing and confirm the subscription in
					Stripe.
				</p>
			)}
		</section>
	);
}
