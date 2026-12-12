"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { TenantBillingState } from "./tenant-billing";
import { createTenantBillingClient } from "./tenant-billing";

export interface TenantBillingPanelProps {
	basePath?: string;
	organizationId?: string;
}

/** Display subscription status and owner actions for the current account. Disabled integrations render nothing. */
export function TenantBillingPanel(props: TenantBillingPanelProps) {
	return (
		<BillingPanel
			key={JSON.stringify([props.basePath, props.organizationId])}
			{...props}
		/>
	);
}

function BillingPanel({ basePath, organizationId }: TenantBillingPanelProps) {
	const client = useMemo(() => createTenantBillingClient(basePath), [basePath]);
	const [state, setState] = useState<TenantBillingState>();
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState(false);
	const [refresh, setRefresh] = useState(0);
	const current = useRef(false);
	useEffect(() => {
		current.current = true;
		let active = true;
		let timer: ReturnType<typeof setTimeout>;
		async function read(remaining: number) {
			try {
				const result = await client.state({ organizationId });
				if (!active) return;
				setState(result);
				setError(false);
				if (
					remaining > 0 &&
					result.enabled &&
					(result.status === "pending" ||
						result.status === "stale" ||
						refresh > 0)
				)
					timer = setTimeout(() => void read(remaining - 1), 5000);
			} catch {
				if (active) setError(true);
			}
		}
		void read(4);
		return () => {
			active = false;
			current.current = false;
			clearTimeout(timer);
		};
	}, [client, organizationId, refresh]);
	async function run(
		operation: "checkout" | "portal" | "refresh",
		plan?: string,
	) {
		setBusy(true);
		setError(false);
		try {
			const scope = { organizationId };
			const response =
				operation === "portal"
					? await client.portal(scope)
					: operation === "checkout"
						? await client.checkout(plan!, scope)
						: await client.refresh(scope);
			if (!current.current) return;
			if ("url" in response && response.url) {
				const url = new URL(response.url);
				if (url.protocol !== "https:" || url.username || url.password)
					throw new Error();
				window.location.assign(url.href);
			} else setRefresh((value) => value + 1);
		} catch {
			if (current.current) setError(true);
		} finally {
			if (current.current) setBusy(false);
		}
	}
	if (!state?.enabled && !error) return null;
	return (
		<section
			className="allauth allauth-stack allauth-profile-section"
			aria-label="Subscription"
			aria-busy={busy}
		>
			<h3>{organizationId ? "Organisation subscription" : "Subscription"}</h3>
			{state?.enabled && (
				<>
					<p role="status">
						{state.active
							? (state.plans.find((plan) => plan.code === state.plan)?.label ??
									state.plan) + " is active."
							: state.status === "pending"
								? "Waiting for checkout confirmation."
								: state.status === "stale"
									? "Waiting for a subscription update."
									: state.status === "none"
										? "No subscription yet."
										: "Subscription status is " +
											state.status.replaceAll("_", " ") +
											"."}
					</p>
					{state.active && state.trialEnd && (
						<p className="allauth-muted">
							Trial ends {new Date(state.trialEnd).toLocaleDateString()}.
						</p>
					)}
					{state.requiredSeats !== undefined &&
						state.purchasedSeats != null && (
							<p className="allauth-muted">
								{state.requiredSeats} seats required, {state.purchasedSeats}{" "}
								purchased.
								{state.status === "insufficient_seats" &&
									" An owner must update the subscription to restore access."}
							</p>
						)}
					{state.periodEnd && state.active && !state.trialEnd && (
						<p className="allauth-muted">
							Current period ends{" "}
							{new Date(state.periodEnd).toLocaleDateString()}.
						</p>
					)}
					{!state.canManage && (
						<p className="allauth-muted">
							Only organisation owners can manage billing.
						</p>
					)}
					{state.canCheckout &&
						state.plans.map((plan) => (
							<button
								key={plan.code}
								disabled={busy}
								type="button"
								onClick={() => void run("checkout", plan.code)}
							>
								Choose {plan.label}
							</button>
						))}
					{state.canOpenPortal && (
						<button
							disabled={busy}
							type="button"
							onClick={() => void run("portal")}
						>
							Manage subscription
						</button>
					)}
					{state.canManage && (
						<button
							type="button"
							className="allauth-secondary"
							disabled={busy}
							onClick={() => void run("refresh")}
						>
							Refresh billing
						</button>
					)}
				</>
			)}
			{error && (
				<div role="alert">
					<p>Billing is unavailable. Check your session and try again.</p>
					<button
						type="button"
						className="allauth-secondary"
						disabled={busy}
						onClick={() => setRefresh((value) => value + 1)}
					>
						Reload billing
					</button>
				</div>
			)}
		</section>
	);
}
