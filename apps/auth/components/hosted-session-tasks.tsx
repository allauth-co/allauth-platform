"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import QRCode from "react-qr-code";
import * as z from "zod";
import { SmsFactor } from "@/sdk/phone";
import { withAuthReturnTo } from "@/sdk/react";
import { HostedProjectCard } from "./hosted-project-forms";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { PasswordInput } from "./ui/password-input";

const status = z.union([
	z.object({
		task: z.literal("verify-sms"),
		suffix: z.string().regex(/^\d{4}$/),
	}),
	z.object({
		task: z.literal("select-organization"),
		organizations: z.array(z.object({ id: z.string(), name: z.string() })),
		hasMore: z.boolean(),
	}),
	z.object({ task: z.literal("enroll-mfa"), passwordRequired: z.boolean() }),
	z.object({
		totpURI: z.string().startsWith("otpauth://totp/"),
		backupCodes: z.array(z.string()).min(1),
	}),
	z.object({
		user: z.object({ id: z.string() }),
		session: z.object({ id: z.string() }),
	}),
	z.object({ cancelled: z.literal(true) }),
]);
type Status = z.infer<typeof status>;
type Step = Exclude<Status, { user: unknown } | { cancelled: true }>;
type Action =
	| "verify-sms"
	| "status"
	| "select-organization"
	| "start-mfa"
	| "verify-mfa"
	| "cancel";

/** Complete a pending project sign-in without copying its cookie into client state. */
export function HostedSessionTasks({
	basePath,
	destination,
}: {
	basePath: string;
	destination: string;
}) {
	const [step, setStep] = useState<Step>();
	const [offset, setOffset] = useState(0);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const active = useRef<AbortController | null>(null);
	const restart = withAuthReturnTo("/sign-in", destination);
	const run = useCallback(
		async (action: Action, body: Record<string, string | number> = {}) => {
			if (active.current) return;
			const controller = new AbortController();
			active.current = controller;
			setBusy(true);
			setError("");
			try {
				const response = await fetch(basePath + "/session-tasks/" + action, {
					method: "POST",
					credentials: "same-origin",
					cache: "no-store",
					redirect: "error",
					signal: controller.signal,
					headers: {
						accept: "application/json",
						"content-type": "application/json",
					},
					body: JSON.stringify(body),
				});
				const value: unknown = await response.json();
				controller.signal.throwIfAborted();
				if (!response.ok) {
					const failure = z
						.object({
							code: z.string().optional(),
							message: z.string().optional(),
						})
						.safeParse(value).data;
					// Invalid codes and expired tasks both return 401. Only a live
					// challenge can still use the displayed setup key and recovery codes.
					if (
						failure?.code === "SESSION_TASK_EXPIRED" ||
						(response.status === 401 && action !== "verify-mfa")
					)
						setStep(undefined);
					setError(failure?.message || "Start sign-in again to continue.");
					return;
				}
				const data = status.parse(value);
				if ("user" in data || "cancelled" in data) {
					setStep(undefined);
					window.location.assign("user" in data ? destination : restart);
					return;
				}
				if (typeof body.offset === "number") setOffset(body.offset);
				setStep(data);
			} catch {
				if (!controller.signal.aborted)
					setError("This step could not be completed. Try signing in again.");
			} finally {
				if (active.current === controller) {
					active.current = null;
					setBusy(false);
				}
			}
		},
		[basePath, destination, restart],
	);
	useEffect(() => {
		void run("status");
		return () => {
			active.current?.abort();
			active.current = null;
		};
	}, [run]);
	const sms = step && "task" in step && step.task === "verify-sms";
	const select = step && "task" in step && step.task === "select-organization";
	return (
		<HostedProjectCard
			title={
				sms
					? "Verify your phone"
					: select
						? "Choose an organization"
						: step
							? "Set up your authenticator"
							: "Finish signing in"
			}
			subtitle="Complete the required steps within ten minutes."
			footer={
				step ? (
					<Button
						type="button"
						variant="ghost"
						disabled={busy}
						onClick={() => void run("cancel")}
					>
						Cancel sign-in
					</Button>
				) : (
					<a href={restart}>Back to sign in</a>
				)
			}
		>
			{!step && busy && <p role="status">Checking sign-in…</p>}
			{sms && (
				<SmsFactor
					basePath={basePath}
					suffix={step.suffix}
					disabled={busy}
					verify={(input) => run("verify-sms", input)}
				/>
			)}
			{select && (
				<div className="grid gap-2">
					{step.organizations.map((org) => (
						<Button
							key={org.id}
							type="button"
							variant="outline"
							disabled={busy}
							onClick={() =>
								void run("select-organization", { organizationId: org.id })
							}
						>
							{org.name}
						</Button>
					))}
					{!step.organizations.length && (
						<p>No active memberships. Start sign-in again.</p>
					)}
					<div className="flex justify-between gap-2">
						{offset > 0 && (
							<Button
								type="button"
								variant="ghost"
								disabled={busy}
								onClick={() => void run("status", { offset: offset - 50 })}
							>
								Previous
							</Button>
						)}
						{step.hasMore && (
							<Button
								type="button"
								variant="ghost"
								disabled={busy}
								onClick={() => void run("status", { offset: offset + 50 })}
							>
								Next
							</Button>
						)}
					</div>
				</div>
			)}
			{step && "passwordRequired" in step && (
				<form
					className="grid gap-4"
					onSubmit={(event) => {
						event.preventDefault();
						const password = new FormData(event.currentTarget).get("password");
						void run(
							"start-mfa",
							typeof password === "string" ? { password } : {},
						);
					}}
				>
					{step.passwordRequired && (
						<label className="grid gap-2 text-sm">
							Current password
							<PasswordInput
								name="password"
								autoComplete="current-password"
								required
								disabled={busy}
							/>
						</label>
					)}
					<Button type="submit" disabled={busy}>
						Set up authenticator app
					</Button>
				</form>
			)}
			{step && "totpURI" in step && (
				<form
					className="grid gap-4 text-sm"
					onSubmit={(event) => {
						event.preventDefault();
						void run("verify-mfa", {
							code: String(new FormData(event.currentTarget).get("code")),
						});
					}}
				>
					<p>Scan this code with your authenticator app.</p>
					<div className="mx-auto bg-white p-3">
						<QRCode
							value={step.totpURI}
							title="Authenticator setup QR code"
							size={148}
						/>
					</div>
					<details>
						<summary>Enter a setup key instead</summary>
						<code className="break-all">
							{new URL(step.totpURI).searchParams.get("secret")}
						</code>
					</details>
					<p>
						Save these one-time recovery codes in a safe place before
						continuing.
					</p>
					<div className="grid grid-cols-2 gap-1 rounded-md border p-3 text-center">
						{step.backupCodes.map((code) => (
							<code key={code}>{code}</code>
						))}
					</div>
					<label className="flex items-center gap-2">
						<input type="checkbox" required disabled={busy} />I saved my
						recovery codes
					</label>
					<label className="grid gap-2">
						Authenticator code
						<Input
							name="code"
							inputMode="numeric"
							pattern="[0-9]{6}"
							autoComplete="one-time-code"
							required
							maxLength={6}
							disabled={busy}
						/>
					</label>
					<Button type="submit" disabled={busy}>
						Verify and sign in
					</Button>
				</form>
			)}
			{error && (
				<p role="alert" className="mt-3 text-sm text-destructive">
					{error}
				</p>
			)}
		</HostedProjectCard>
	);
}
