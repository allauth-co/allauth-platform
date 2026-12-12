"use client";

import { useEffect, useState } from "react";
import type { AllAuthClient, AllAuthDeviceAccount } from "./client";
import { authError } from "./helpers";

/** Show accounts signed in on this browser. Refresh the app after a successful change of identity. */
export function DeviceAccounts({
	client,
	onSwitched,
}: {
	client: Pick<AllAuthClient, "deviceAccounts">;
	onSwitched?: () => void;
}) {
	const [accounts, setAccounts] = useState<AllAuthDeviceAccount[]>([]);
	const [open, setOpen] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [confirm, setConfirm] = useState("");
	const [revision, reload] = useState(0);
	useEffect(() => {
		if (!open) return;
		const abort = new AbortController();
		setAccounts([]);
		setError("");
		setConfirm("");
		setBusy(true);
		void client.deviceAccounts
			.list({ signal: abort.signal })
			.then(({ data, error }) => {
				if (abort.signal.aborted) return;
				setBusy(false);
				if (error || !Array.isArray(data))
					setError(error ? authError(error) : "Please sign in again.");
				else setAccounts(data);
			});
		return () => abort.abort();
	}, [open, client, revision]);
	async function choose(
		account: AllAuthDeviceAccount,
		action: "switch" | "remove",
	) {
		if (busy || account.current) return;
		setBusy(true);
		setError("");
		const result = await client.deviceAccounts[action]({
			handle: account.handle,
		});
		if (result.error || !result.data?.success) {
			setError(
				result.error
					? authError(result.error)
					: "Review your signed-in accounts and try again.",
			);
			setBusy(false);
			return;
		}
		setAccounts([]);
		setConfirm("");
		if (action === "remove") reload((value) => value + 1);
		else if (onSwitched) {
			setOpen(false);
			setBusy(false);
			onSwitched();
		} else window.location.reload();
	}
	return (
		<section
			aria-label="Accounts on this device"
			className="allauth allauth-stack allauth-profile-section"
		>
			<button
				type="button"
				className="allauth-secondary"
				aria-expanded={open}
				disabled={open && busy}
				onClick={() => setOpen((value) => !value)}
			>
				Switch account
			</button>
			{open && (
				<>
					{busy && <p role="status">Updating accounts…</p>}
					{error && (
						<>
							<p role="alert">{error}</p>
							<button
								className="allauth-secondary"
								type="button"
								disabled={busy}
								onClick={() => reload((value) => value + 1)}
							>
								Refresh accounts
							</button>
						</>
					)}
					{accounts.map((account) => (
						<div className="allauth-row" key={account.handle}>
							<span>{account.email}</span>
							{account.current ? (
								<span className="allauth-muted">Current account</span>
							) : confirm === account.handle ? (
								<>
									<button
										type="button"
										className="allauth-secondary"
										disabled={busy}
										onClick={() => void choose(account, "remove")}
									>
										Confirm sign out
									</button>
									<button
										type="button"
										className="allauth-secondary"
										disabled={busy}
										onClick={() => setConfirm("")}
									>
										Cancel
									</button>
								</>
							) : (
								<>
									<button
										type="button"
										className="allauth-primary"
										disabled={busy}
										aria-label={"Switch to " + account.email}
										onClick={() => void choose(account, "switch")}
									>
										Switch
									</button>
									<button
										type="button"
										className="allauth-secondary"
										disabled={busy}
										aria-label={"Sign out " + account.email}
										onClick={() => setConfirm(account.handle)}
									>
										Sign out
									</button>
								</>
							)}
						</div>
					))}
					{accounts.length === 1 && (
						<p className="allauth-muted">
							Sign in with another account on this browser to switch between
							accounts.
						</p>
					)}
				</>
			)}
		</section>
	);
}
