"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type {
	DomainProof,
	EnrollmentQueue,
	InvitationOffer,
} from "@/lib/organization-enrollment/policy";
import type { AllAuthClient } from "@/sdk/client";
import {
	useAccountBasePath,
	useAccountRequest,
} from "./hosted-organization-client";
import {
	useHostedOrganizationAction,
	useHostedOrganizationPermission,
} from "./hosted-organization-management";
import { Button } from "./ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const endpoint = "organization/enrollment";

/** Matching users always choose whether to accept an offer or share their address with reviewers. */
export function OrganizationOffers({
	sessionId,
	refresh,
}: {
	sessionId: string;
	refresh: () => Promise<void>;
}) {
	const request = useAccountRequest();
	const basePath = useAccountBasePath();
	const { busy, error, run } = useHostedOrganizationAction();
	const query = useQuery({
		queryKey: ["organization-offers", basePath, sessionId],
		enabled: basePath !== "/api/auth",
		gcTime: 0,
		queryFn: ({ signal }) =>
			request(endpoint, { action: "discover" }, signal) as Promise<{
				offers: InvitationOffer[];
			}>,
	});
	if (!query.data?.offers.length || query.isError || basePath === "/api/auth")
		return null;
	return (
		<Card>
			<CardHeader>
				<CardTitle>Organizations for your verified email</CardTitle>
			</CardHeader>
			<CardContent className="grid gap-3">
				{query.data.offers.map((offer) => {
					const accept = offer.mode === "invitation";
					const action = accept
						? "accept"
						: offer.pending
							? "withdraw"
							: "request";
					return (
						<div
							key={offer.organizationId}
							className="flex flex-wrap items-center justify-between gap-3"
						>
							<div>
								<p className="font-medium">{offer.name}</p>
								<p className="text-sm text-muted-foreground">
									{accept
										? "Join as a member."
										: offer.pending
											? "Waiting for an administrator to review your request."
											: "An administrator will see your verified email and review your request."}
								</p>
							</div>
							<Button
								size="sm"
								variant="outline"
								disabled={busy}
								onClick={() =>
									void run(
										async () => {
											await request(endpoint, {
												action,
												organizationId: offer.organizationId,
											});
											if (accept) await refresh();
											await query.refetch();
										},
										accept
											? "Joined organization"
											: offer.pending
												? "Request withdrawn"
												: "Request sent",
									)
								}
							>
								{accept
									? "Accept invitation"
									: offer.pending
										? "Withdraw request"
										: "Request to join"}
							</Button>
							{accept && (
								<Button
									size="sm"
									variant="ghost"
									disabled={busy}
									onClick={() => {
										if (
											!window.confirm(
												"Decline this offer? A direct invitation will be needed to join later.",
											)
										)
											return;
										void run(async () => {
											await request(endpoint, {
												action: "decline",
												organizationId: offer.organizationId,
											});
											await query.refetch();
										}, "Invitation declined");
									}}
								>
									Decline
								</Button>
							)}
						</div>
					);
				})}
				{error && (
					<p role="alert" className="text-sm text-destructive">
						{error}
					</p>
				)}
			</CardContent>
		</Card>
	);
}

/** Show the review queue only to verified organization managers. The server repeats both checks. */
export function OrganizationReviews({
	client,
	organizationId,
	userId,
}: {
	client: AllAuthClient;
	organizationId: string;
	userId: string;
}) {
	const request = useAccountRequest();
	const basePath = useAccountBasePath();
	const members = useHostedOrganizationPermission(
		client,
		userId,
		organizationId,
		"member",
		"create",
	);
	const invite = useHostedOrganizationPermission(
		client,
		userId,
		organizationId,
		"invitation",
		"create",
	);
	const enabled = Boolean(
		members.data && invite.data && basePath !== "/api/auth",
	);
	const { busy, error, run } = useHostedOrganizationAction();
	const cache = useQueryClient();
	const [offset, setOffset] = useState(0);
	const query = useQuery({
		queryKey: [
			"organization-requests",
			basePath,
			organizationId,
			userId,
			offset,
		],
		enabled,
		gcTime: 0,
		queryFn: ({ signal }) =>
			request(
				endpoint,
				{ action: "queue", organizationId, offset },
				signal,
			) as Promise<EnrollmentQueue>,
	});
	if (
		!enabled ||
		!query.data ||
		query.isError ||
		(!offset && !query.data.requests.length)
	)
		return null;
	return (
		<Card>
			<CardHeader>
				<CardTitle>Membership requests</CardTitle>
			</CardHeader>
			<CardContent className="grid gap-3">
				<p className="text-sm text-muted-foreground">
					Approval adds a member. Rejection prevents future domain offers for
					this account. You can still send a direct invitation.
				</p>
				{query.data.requests.map((item) => (
					<div
						key={item.id}
						className="flex flex-wrap items-center justify-between gap-3"
					>
						<span className="break-all text-sm">{item.email}</span>
						<div className="flex gap-2">
							{(["approve", "reject"] as const).map((decision) => (
								<Button
									key={decision}
									variant="outline"
									size="sm"
									disabled={busy}
									onClick={() => {
										if (
											decision === "reject" &&
											!window.confirm(
												"Reject the request from " + item.email + "?",
											)
										)
											return;
										void run(
											async () => {
												await request(endpoint, {
													action: "review",
													decision,
													organizationId,
													requestId: item.id,
												});
												await query.refetch();
												await cache.invalidateQueries({
													queryKey: ["hosted-organization"],
												});
											},
											decision === "approve"
												? "Member added"
												: "Request rejected",
										);
									}}
								>
									{decision === "approve" ? "Approve" : "Reject"}
								</Button>
							))}
						</div>
					</div>
				))}
				{(offset > 0 || query.data.more) && (
					<div className="flex gap-2">
						<Button
							size="sm"
							variant="outline"
							disabled={busy || !offset}
							onClick={() => setOffset(offset - 25)}
						>
							Previous
						</Button>
						<Button
							size="sm"
							variant="outline"
							disabled={busy || !query.data.more}
							onClick={() => setOffset(offset + 25)}
						>
							Next
						</Button>
					</div>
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

/** Let a verified owner initiate a DNS proof. Enrollment remains a separate management decision. */
export function OrganizationProof({
	organizationId,
}: {
	organizationId: string;
}) {
	const basePath = useAccountBasePath();
	const request = useAccountRequest();
	const { busy, error, run } = useHostedOrganizationAction();
	const [proof, setProof] = useState<DomainProof>();
	if (basePath === "/api/auth") return null;
	return (
		<details className="space-y-3 rounded-md border p-4 text-sm">
			<summary className="cursor-pointer font-medium">
				Verify your email domain
			</summary>
			<p>
				Request a DNS record for the domain of your verified email address. Your
				workspace administrator must check the record and choose how people can
				join.
			</p>
			<Button
				type="button"
				size="sm"
				variant="outline"
				disabled={busy}
				onClick={() =>
					void run(async () => {
						setProof(undefined);
						setProof(
							(await request(endpoint, {
								action: "requestDomain",
								organizationId,
							})) as DomainProof,
						);
					}, "Domain request loaded")
				}
			>
				Get DNS instructions
			</Button>
			{error && <p role="alert">{error}</p>}
			{proof && (
				<div role="status" className="space-y-1 break-all">
					<p>
						{proof.verified
							? "Verified until"
							: "Add this TXT record and request a check before"}{" "}
						{new Date(proof.expiresAt).toLocaleString()}.
					</p>
					<dl>
						<dt>Name</dt>
						<dd>
							<code>{proof.hostname}</code>
						</dd>
						<dt>Value</dt>
						<dd>
							<code>{proof.challenge}</code>
						</dd>
					</dl>
				</div>
			)}
		</details>
	);
}
