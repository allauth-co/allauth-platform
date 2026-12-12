"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import * as z from "zod";
import {
	useAccountBasePath,
	useAccountRequest,
} from "./hosted-organization-client";
import { useHostedOrganizationAction } from "./hosted-organization-management";
import { Button } from "./ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { Input } from "./ui/input";
import { Label } from "./ui/label";

const address = z.object({
	id: z.uuid(),
	email: z.email(),
	verifiedAt: z.string(),
});
const profile = z.object({
	primary: z.email(),
	addresses: z.array(address).max(4),
	canPromote: z.boolean(),
});
const challenge = z.object({ requestId: z.uuid() });
type Action = "add" | "remove" | "promote";
const actions = {
	add: "Verify address",
	remove: "Remove address",
	promote: "Make primary",
};

/** Verify contact changes in the active hosted account without retaining codes in the query cache. */
export function HostedProfileEmails({
	userId,
	refresh,
}: {
	userId: string;
	refresh: () => Promise<void>;
}) {
	const base = useAccountBasePath();
	const request = useAccountRequest();
	const cache = useQueryClient();
	const key = ["profile-emails", base, userId];
	const { data, error: loadError } = useQuery({
		queryKey: key,
		queryFn: async ({ signal }) =>
			profile.parse(await request("profile/emails", undefined, signal)),
		retry: false,
		gcTime: 0,
	});
	const prefix = useId();
	const [email, setEmail] = useState("");
	const [pending, setPending] = useState<{
		action: Action;
		requestId: string;
		email: string;
	}>();
	const [code, setCode] = useState("");
	const [primaryCode, setPrimaryCode] = useState("");
	const { busy, error, run } = useHostedOrganizationAction();
	const cancel = () => {
		setCode("");
		setPrimaryCode("");
		setPending(undefined);
	};
	const start = (action: Action, target?: z.infer<typeof address>) => {
		void run(async () => {
			const { requestId } = challenge.parse(
				await request(
					"profile/emails/request",
					target ? { action, id: target.id } : { action, email: email.trim() },
				),
			);
			setPending({ action, requestId, email: target?.email ?? email.trim() });
		}, "Verification requested");
	};
	const verify = () => {
		if (!pending) return;
		void run(async () => {
			const result = profile.parse(
				await request("profile/emails/verify", {
					requestId: pending.requestId,
					code,
					...(pending.action === "promote" && { primaryCode }),
				}),
			);
			await cache.cancelQueries({ queryKey: key });
			cache.setQueryData(key, result);
			setEmail("");
			cancel();
			if (pending.action === "promote") await refresh();
		}, "Email addresses updated");
	};
	return (
		<Card>
			<CardHeader>
				<CardTitle>Verified email addresses</CardTitle>
			</CardHeader>
			<CardContent className="space-y-4">
				{!data && !loadError && <p role="status">Loading addresses…</p>}
				{loadError && (
					<p role="alert" className="text-sm text-muted-foreground">
						Additional addresses are unavailable for this account.
					</p>
				)}
				{data && (
					<>
						<div className="text-sm">
							<p className="break-all font-medium">{data.primary} · Primary</p>
							<p className="text-muted-foreground">
								Sign-in and password recovery use your primary address.
							</p>
						</div>
						{data.addresses.map((item) => (
							<div
								className="flex flex-wrap items-center justify-between gap-2 border-t pt-3"
								key={item.id}
							>
								<span className="break-all text-sm">{item.email}</span>
								{!pending && (
									<div className="flex gap-2">
										{data.canPromote && (
											<Button
												type="button"
												size="sm"
												variant="outline"
												disabled={busy}
												onClick={() => start("promote", item)}
											>
												Make primary
											</Button>
										)}
										<Button
											type="button"
											size="sm"
											variant="ghost"
											disabled={busy}
											onClick={() => start("remove", item)}
										>
											Remove
										</Button>
									</div>
								)}
							</div>
						))}
						{pending ? (
							<form
								aria-label="Verify email change"
								className="grid gap-3"
								onSubmit={(event) => {
									event.preventDefault();
									verify();
								}}
							>
								<p className="break-words text-sm" role="status">
									{pending.action === "promote"
										? "Enter both codes to switch your primary address. Your current address will stay on your profile."
										: pending.action === "remove"
											? "Confirm removal of " +
												pending.email +
												" using the code sent to your primary address."
											: "If this address is available, check its inbox for a code."}{" "}
									Codes expire in 10 minutes.
								</p>
								<Label htmlFor={prefix + "-code"} className="break-all">
									Code for{" "}
									{pending.action === "remove" ? data.primary : pending.email}
								</Label>
								<Input
									id={prefix + "-code"}
									value={code}
									inputMode="numeric"
									autoComplete="one-time-code"
									pattern="[0-9]{6}"
									maxLength={6}
									required
									disabled={busy}
									onChange={(event) => setCode(event.target.value)}
								/>
								{pending.action === "promote" && (
									<>
										<Label
											htmlFor={prefix + "-primary-code"}
											className="break-all"
										>
											Code for {data.primary}
										</Label>
										<Input
											id={prefix + "-primary-code"}
											value={primaryCode}
											inputMode="numeric"
											autoComplete="off"
											pattern="[0-9]{6}"
											maxLength={6}
											required
											disabled={busy}
											onChange={(event) => setPrimaryCode(event.target.value)}
										/>
									</>
								)}
								<div className="flex flex-wrap gap-2">
									<Button type="submit" disabled={busy}>
										{actions[pending.action]}
									</Button>
									<Button
										type="button"
										variant="outline"
										disabled={busy}
										onClick={cancel}
									>
										Back
									</Button>
								</div>
							</form>
						) : data.addresses.length < 4 ? (
							<form
								aria-label="Add email address"
								className="grid gap-3"
								onSubmit={(event) => {
									event.preventDefault();
									start("add");
								}}
							>
								<Label htmlFor={prefix + "-address"}>
									Additional email address
								</Label>
								<Input
									id={prefix + "-address"}
									value={email}
									type="email"
									required
									maxLength={320}
									autoComplete="email"
									disabled={busy}
									onChange={(event) => setEmail(event.target.value)}
								/>
								<Button
									type="submit"
									disabled={
										busy ||
										!email.trim() ||
										email.trim().toLowerCase() === data.primary.toLowerCase()
									}
								>
									Send verification code
								</Button>
							</form>
						) : (
							<p className="text-sm text-muted-foreground">
								Remove an address before adding another.
							</p>
						)}
					</>
				)}
				{error && (
					<p role="alert" className="text-sm text-destructive">
						{error}
					</p>
				)}
			</CardContent>
		</Card>
	);
}
