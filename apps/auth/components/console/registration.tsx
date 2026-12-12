"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import type { RegistrationPolicy } from "@/lib/auth-policy/registration";
import { DateText, managementRequest, StateMessage } from "./common";

const initial: RegistrationPolicy = {
	mode: "open",
	allow: [],
	deny: [],
	blockAliases: false,
	blockDisposable: false,
};
type Entry = {
	id: string;
	version: number;
	email: string;
	status: "waiting" | "approved" | "invited";
	expiresAt: string;
	mailStatus?: keyof typeof deliveryLabels | null;
	mailAttemptedAt?: string | null;
};
const deliveryLabels = {
	sending: "Sending email",
	accepted: "Provider accepted email",
	delivered: "Provider reported delivery",
	failed: "Could not confirm provider acceptance",
	cancelled: "Email cancelled",
	unknown: "Delivery unknown. Check the provider before resending.",
};

const input = "w-full rounded-md border bg-background p-2 text-sm";

/** New-user restrictions share the environment's versioned settings save. */
export function RegistrationSettings({
	project,
	emailAvailable,
	countryLookup,
	value,
	onChange,
	busy,
	dirty,
	invalid,
	enabled,
	verified,
}: {
	project: string;
	emailAvailable: boolean;
	countryLookup?: boolean;
	value?: RegistrationPolicy;
	onChange: (policy?: RegistrationPolicy) => void;
	busy: boolean;
	dirty: boolean;
	invalid: boolean;
	enabled: boolean;
	verified: boolean;
}) {
	return (
		<>
			<section className="console-card mb-6">
				<div className="console-setting-row">
					<div>
						<strong>Registration controls</strong>
						<p>
							Apply rules to new public accounts. Existing members keep their
							access.
						</p>
					</div>
					<Switch
						checked={!!value}
						aria-label="Registration controls"
						disabled={busy}
						onCheckedChange={(checked) =>
							onChange(checked ? initial : undefined)
						}
					/>
				</div>
				{value && (
					<fieldset
						disabled={busy}
						className="console-card-body space-y-4 text-sm"
					>
						{!enabled && (
							<p role="status">
								New sign-ups are closed. Enable them under Email &amp; password
								before granting access.
							</p>
						)}
						{!verified && (
							<p role="alert">
								Turn on email verification under Email &amp; password before
								saving registration controls.
							</p>
						)}
						<p>
							Anonymous accounts and new wallet-only registrations are
							unavailable while these controls are on.
						</p>
						<label className="block">
							Who can register
							<select
								className={input}
								value={value.mode}
								onChange={(event) =>
									onChange({
										...value,
										mode: event.target.value as RegistrationPolicy["mode"],
									})
								}
							>
								<option value="open">Anyone who meets the rules</option>
								<option value="invite-only">Invited addresses only</option>
								<option value="waitlist">
									Invitations and approved waitlist requests
								</option>
							</select>
						</label>
						<div className="grid gap-4 sm:grid-cols-2">
							{(["allow", "deny"] as const).map((key) => (
								<label key={key}>
									{key === "allow"
										? "Allowed emails or domains"
										: "Blocked emails or domains"}
									<textarea
										className={input}
										rows={4}
										spellCheck={false}
										value={value[key].join("\n")}
										placeholder="example.com"
										onChange={(event) =>
											onChange({
												...value,
												[key]: event.target.value
													? event.target.value.split("\n")
													: [],
											})
										}
									/>
								</label>
							))}
						</div>
						<p>
							Use one entry per line. Leave the allowed list empty to accept any
							domain. Blocked domains include subdomains and take precedence
							over invitations.
						</p>
						<div className="grid gap-3 sm:grid-cols-2">
							{(["blockedNetworks", "blockedCountries"] as const).map((key) => (
								<label key={key}>
									{key === "blockedNetworks"
										? "Blocked IP networks"
										: "Blocked countries"}
									<textarea
										className={input}
										rows={3}
										spellCheck={false}
										disabled={
											key === "blockedCountries" &&
											!countryLookup &&
											!value.blockedCountries?.length
										}
										value={value[key]?.join("\n") ?? ""}
										placeholder={
											key === "blockedNetworks" ? "192.0.2.0/24" : "AU"
										}
										onChange={(event) =>
											onChange({
												...value,
												[key]: event.target.value
													? event.target.value.split("\n")
													: [],
											})
										}
									/>
								</label>
							))}
						</div>
						<p>
							Enter one IPv4 or IPv6 network in CIDR notation or one two-letter
							country code per line. These rules also apply to invitations and
							waitlist requests. An unknown address or required country prevents
							registration. Check trusted proxy settings first.
						</p>
						{!countryLookup && (
							<p role="status">
								Country lookup is unavailable. Configure a local City database
								or clear existing country rules to allow registration.
							</p>
						)}
						{(["blockAliases", "blockDisposable"] as const).map((option) => (
							<label className="flex items-center gap-2" key={option}>
								<input
									type="checkbox"
									checked={value[option]}
									onChange={(event) =>
										onChange({ ...value, [option]: event.target.checked })
									}
								/>
								{option === "blockAliases"
									? "Block plus tags, dotted Gmail addresses and Googlemail aliases"
									: "Block known disposable email domains"}
							</label>
						))}
						<label className="flex items-center gap-2">
							<input
								type="checkbox"
								checked={!!value.terms}
								onChange={(event) =>
									onChange({
										...value,
										terms: event.target.checked
											? { url: "", version: "" }
											: undefined,
									})
								}
							/>
							Require agreement to terms
						</label>
						{value.terms && (
							<div className="grid gap-4 sm:grid-cols-2">
								<label>
									Public HTTPS terms URL
									<input
										className={input}
										type="url"
										value={value.terms.url}
										onChange={(event) =>
											onChange({
												...value,
												terms: {
													version: value.terms!.version,
													url: event.target.value,
												},
											})
										}
									/>
								</label>
								<label>
									Terms version
									<input
										className={input}
										maxLength={64}
										value={value.terms.version}
										onChange={(event) =>
											onChange({
												...value,
												terms: {
													url: value.terms!.url,
													version: event.target.value,
												},
											})
										}
									/>
								</label>
							</div>
						)}
						{invalid && verified && (
							<p role="alert">
								Check the rules, terms URL and version. Use up to 50 unique
								entries per list, without blank lines. Keep the combined rules
								under 2,600 characters.
							</p>
						)}
					</fieldset>
				)}
			</section>
			{dirty ? (
				<p>Save or discard your changes to manage invitations.</p>
			) : (
				<RegistrationQueue
					key={project}
					project={project}
					emailAvailable={emailAvailable}
					granting={enabled && !!value && value.mode !== "open"}
					waitlist={value?.mode === "waitlist"}
				/>
			)}
		</>
	);
}

function RegistrationQueue({
	project,
	emailAvailable,
	granting,
	waitlist,
}: {
	project: string;
	emailAvailable: boolean;
	granting: boolean;
	waitlist: boolean;
}) {
	const path = `/api/admin/projects/${encodeURIComponent(project)}/registration`;
	const [offset, setOffset] = useState(0);
	const [email, setEmail] = useState("");
	const [sendEmail, setSendEmail] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const [message, setMessage] = useState("");
	const list = useQuery({
		queryKey: ["registration", project, offset],
		queryFn: ({ signal }) =>
			managementRequest<{ items: Entry[]; more: boolean }>(
				`${path}?offset=${offset}`,
				{ signal },
			),
	});
	async function change(
		action: "approve" | "invite" | "decline" | "revoke" | "send",
		entry?: Entry,
		notify = false,
	) {
		setBusy(true);
		setError("");
		setMessage("");
		try {
			const result = await managementRequest<{
				mailStatus?: keyof typeof deliveryLabels;
			}>(path, {
				method: "POST",
				body: JSON.stringify({
					action,
					...(entry ? { id: entry.id, version: entry.version } : { email }),
					...(notify && { sendEmail: true }),
				}),
			});
			setEmail("");
			setSendEmail(false);
			setMessage(
				result.mailStatus
					? deliveryLabels[result.mailStatus]
					: action === "invite" || action === "approve"
						? "Access granted for seven days. Share your sign-up link with the recipient."
						: "Access updated.",
			);
		} catch (cause) {
			setError(
				cause instanceof Error ? cause.message : "Access could not be updated.",
			);
		} finally {
			await list.refetch();
			setBusy(false);
		}
	}
	return (
		<section className="console-card">
			<div className="console-card-heading">
				<div>
					<h2>Invitations and requests</h2>
					<p>
						Share the sign-up link yourself or choose email delivery.
						Invitations and approvals link to /sign-up on the application's
						primary HTTPS origin. Confirm the page works there first.
					</p>
					{!emailAvailable && (
						<p>
							Configure project email delivery to send invitations and waitlist
							updates.
						</p>
					)}
				</div>
			</div>
			<div className="console-card-body space-y-3">
				{granting && (
					<form
						className="flex flex-wrap gap-2"
						onSubmit={(event) => {
							event.preventDefault();
							void change("invite", undefined, sendEmail);
						}}
					>
						<label className="grow">
							Invite by email address
							<input
								type="email"
								required
								maxLength={320}
								className={input}
								disabled={busy}
								value={email}
								onChange={(event) => setEmail(event.target.value)}
							/>
						</label>
						<label className="flex items-center gap-2">
							<input
								type="checkbox"
								checked={sendEmail}
								onChange={(event) => setSendEmail(event.target.checked)}
								disabled={busy || !emailAvailable}
							/>
							Email invitation
						</label>
						<Button
							type="submit"
							disabled={busy || (sendEmail && !emailAvailable)}
							className="self-end"
						>
							{sendEmail ? "Grant access and email" : "Grant access"}
						</Button>
					</form>
				)}
				{error && <p role="alert">{error}</p>}
				{message && <p role="status">{message}</p>}
				<StateMessage loading={list.isPending} error={list.error} />
				{list.data && !list.data.items.length && (
					<p>No active requests or invitations on this page.</p>
				)}
				{list.data?.items.map((entry) => (
					<div className="console-setting-row flex-wrap" key={entry.id}>
						<div>
							<strong className="break-all">{entry.email}</strong>
							<p>
								{entry.status} · Expires <DateText value={entry.expiresAt} />
							</p>
							{entry.mailStatus && (
								<p>
									{deliveryLabels[entry.mailStatus]}
									{entry.mailAttemptedAt && (
										<>
											{" "}
											· <DateText value={entry.mailAttemptedAt} />
										</>
									)}
								</p>
							)}
						</div>
						<div className="flex flex-wrap gap-2">
							{granting && (entry.status === "invited" || waitlist) && (
								<Button
									variant="outline"
									disabled={
										busy || !emailAvailable || entry.mailStatus === "sending"
									}
									onClick={() => void change("send", entry)}
								>
									{entry.status === "waiting"
										? entry.mailStatus
											? "Resend receipt"
											: "Email receipt"
										: entry.mailStatus
											? "Resend email"
											: "Send email"}
								</Button>
							)}
							{entry.status === "waiting" ? (
								<>
									<Button
										disabled={busy || !granting || !waitlist}
										onClick={() => void change("approve", entry)}
									>
										Approve
									</Button>
									<Button
										disabled={busy || !granting || !waitlist || !emailAvailable}
										onClick={() => void change("approve", entry, true)}
									>
										Approve and email
									</Button>
									<Button
										variant="outline"
										disabled={busy}
										onClick={() => void change("decline", entry)}
									>
										Decline
									</Button>
								</>
							) : (
								<Button
									variant="outline"
									disabled={busy}
									onClick={() => void change("revoke", entry)}
								>
									Revoke
								</Button>
							)}
						</div>
					</div>
				))}
				<div className="flex gap-2">
					{offset > 0 && (
						<Button disabled={busy} onClick={() => setOffset(offset - 50)}>
							Previous
						</Button>
					)}
					{list.data?.more && (
						<Button disabled={busy} onClick={() => setOffset(offset + 50)}>
							Next
						</Button>
					)}
					<Button
						variant="ghost"
						disabled={busy}
						onClick={() => void list.refetch()}
					>
						Refresh
					</Button>
				</div>
			</div>
		</section>
	);
}
