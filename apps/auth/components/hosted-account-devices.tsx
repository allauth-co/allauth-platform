"use client";

import { useQuery } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useState } from "react";
import * as z from "zod";
import type { AllAuthClient } from "@/sdk/client";
import { HostedSecurityReauthentication } from "./hosted-account-security-credentials";
import {
	useAccountBasePath,
	useAccountRequest,
} from "./hosted-organization-client";
import { useHostedOrganizationAction } from "./hosted-organization-management";
import { Button } from "./ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "./ui/card";
import { Input } from "./ui/input";
import { PasswordInput } from "./ui/password-input";

const device = z.object({
	id: z.string(),
	kind: z.enum(["recognized", "mfa"]),
	current: z.boolean(),
	createdAt: z.iso.datetime(),
	lastSeenAt: z.iso.datetime().nullable(),
	expiresAt: z.iso.datetime(),
});
const listing = z.object({
	devices: z.array(device),
	hasMore: z.boolean(),
	reverification: z.object({
		fresh: z.boolean(),
		seconds: z.number().int().positive(),
		method: z.enum(["password", "password-totp", "sign-in"]),
	}),
});

/** Manage sign-in recognition and MFA trust independently of active account sessions. */
export function HostedAccountDevices({
	userId,
	client,
}: {
	userId: string;
	client: AllAuthClient;
}) {
	const request = useAccountRequest();
	const base = useAccountBasePath();
	const [open, setOpen] = useState(false);
	const [offset, setOffset] = useState(0);
	const action = useHostedOrganizationAction();
	const query = useQuery({
		queryKey: ["trusted-devices", base, userId, offset],
		enabled: open,
		retry: false,
		gcTime: 0,
		queryFn: async ({ signal }) =>
			listing.parse(await request("session/devices", { offset }, signal)),
	});
	const data = open && query.isSuccess ? query.data : undefined;
	const busy = action.busy || query.isFetching;
	function verify(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const form = event.currentTarget;
		const fields = new FormData(form);
		const password = fields.get("password");
		const code = fields.get("code");
		form.reset();
		if (typeof password !== "string" || !password) return;
		void action.run(async () => {
			const response = await request("session/reverify", {
				password,
				...(code && { code }),
			});
			z.object({ verified: z.literal(true) }).parse(response);
			await query.refetch();
		}, "Identity confirmed. Retry the security change.");
	}
	function forget(target?: z.infer<typeof device>) {
		if (
			!target &&
			!window.confirm(
				"Forget all recognized browsers and remembered MFA checks for this account? Your active sessions will stay signed in.",
			)
		)
			return;
		void action.run(
			async () => {
				try {
					const result = await request(
						"session/forget-device",
						target ? { id: target.id, kind: target.kind } : { all: true },
					);
					z.object({ forgotten: z.number().int().nonnegative() }).parse(result);
				} finally {
					if (offset) setOffset(0);
					else await query.refetch();
				}
			},
			target ? "Trust removed" : "All browser trust removed",
		);
	}
	return (
		<Card>
			<CardHeader>
				<CardTitle>Identity and trusted devices</CardTitle>
				<CardDescription>
					Confirm your identity for sensitive changes or review browsers
					remembered at sign-in.
				</CardDescription>
			</CardHeader>
			<CardContent className="space-y-4 text-sm">
				<Button
					type="button"
					variant="outline"
					size="sm"
					disabled={busy}
					onClick={() => (open ? void query.refetch() : setOpen(true))}
				>
					{open ? "Refresh devices" : "Review trusted devices"}
				</Button>
				{query.isError && (
					<p role="alert">
						Device details are unavailable. Refresh to try again.
					</p>
				)}
				{data && (
					<>
						{!data.reverification.fresh &&
							(data.reverification.method === "sign-in" ? (
								<HostedSecurityReauthentication client={client} />
							) : (
								<form onSubmit={verify} className="grid gap-3">
									<label className="grid gap-2">
										Current password
										<PasswordInput
											required
											disabled={busy}
											autoComplete="current-password"
											name="password"
										/>
									</label>
									{data.reverification.method === "password-totp" && (
										<label className="grid gap-2">
											Authenticator code
											<Input
												name="code"
												required
												disabled={busy}
												autoComplete="one-time-code"
												inputMode="numeric"
												pattern="[0-9]{6}"
												maxLength={6}
											/>
										</label>
									)}
									<div>
										<Button type="submit" size="sm" disabled={busy}>
											Confirm identity
										</Button>
									</div>
								</form>
							))}
						{data.reverification.fresh && (
							<p role="status">Your identity was recently confirmed.</p>
						)}
						<p className="text-muted-foreground">
							Browser recognition and remembered MFA checks are separate.
							Forgetting them affects future sign-ins. To end access now, sign
							out the device under Active sessions.
						</p>
						{data.devices.length === 0 && (
							<p>No remembered devices on this page.</p>
						)}
						{data.devices.map((item) => (
							<div
								key={item.kind + "-" + item.id}
								className="flex flex-wrap items-center justify-between gap-3 border-b pb-3"
							>
								<div>
									<p className="font-medium">
										{item.kind === "mfa"
											? "Remembered MFA check"
											: "Recognized browser"}
										{item.current ? " · This browser" : ""}
									</p>
									<p className="text-xs text-muted-foreground">
										{item.lastSeenAt ? "Last seen" : "Remembered"}{" "}
										{new Date(
											item.lastSeenAt ?? item.createdAt,
										).toLocaleString()}{" "}
										· Expires {new Date(item.expiresAt).toLocaleString()}
									</p>
								</div>
								<Button
									type="button"
									disabled={!data.reverification.fresh || busy}
									size="sm"
									variant="outline"
									onClick={() => forget(item)}
								>
									{item.kind === "mfa" ? "Require MFA again" : "Forget browser"}
								</Button>
							</div>
						))}
						<div className="flex flex-wrap gap-2">
							{offset > 0 && (
								<Button
									variant="outline"
									size="sm"
									type="button"
									disabled={busy}
									onClick={() => setOffset(offset - 50)}
								>
									Previous
								</Button>
							)}
							{data.hasMore && (
								<Button
									variant="outline"
									size="sm"
									type="button"
									disabled={busy}
									onClick={() => setOffset(offset + 50)}
								>
									Next
								</Button>
							)}
							{data.devices.length > 0 && (
								<Button
									variant="outline"
									size="sm"
									disabled={!data.reverification.fresh || busy}
									type="button"
									onClick={() => forget()}
								>
									Forget all devices
								</Button>
							)}
						</div>
					</>
				)}
				{action.error && (
					<p role="alert" className="text-destructive">
						{action.error}
					</p>
				)}
			</CardContent>
		</Card>
	);
}
