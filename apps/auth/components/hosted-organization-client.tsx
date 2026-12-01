"use client";

import type { ReactNode } from "react";
import { createContext, useCallback, useContext, useMemo } from "react";
import { hostedAccountRequest } from "@/lib/domains/hosted-account-transport";
import { hostedSdkBasePath } from "@/lib/domains/hosted-sdk-policy";
import type { AllAuthClient } from "@/sdk/client";
import { createAllAuthClient } from "@/sdk/client";

export const platformBrowserClient = createAllAuthClient("/api/auth", () => {
	window.location.assign(`/two-factor${window.location.search}`);
});

const AccountTransportContext = createContext<string>(hostedSdkBasePath);

export function useAccountBasePath() {
	return useContext(AccountTransportContext);
}

/** Bind account mutations to the same origin and realm as the current session. */
export function useAccountRequest() {
	const basePath = useAccountBasePath();
	return useCallback(
		(
			endpoint: Parameters<typeof hostedAccountRequest>[0],
			body?: object,
			signal?: AbortSignal,
			query?: URLSearchParams,
		) => hostedAccountRequest(endpoint, body, signal, query, basePath),
		[basePath],
	);
}

const HostedOrganizationContext = createContext<AllAuthClient | null>(null);

export function HostedOrganizationProvider({
	enabled,
	basePath = hostedSdkBasePath,
	children,
}: {
	enabled: boolean;
	basePath?: string;
	children: ReactNode;
}) {
	const client = useMemo(() => {
		if (!enabled) return null;
		return basePath === "/api/auth"
			? platformBrowserClient
			: createAllAuthClient(basePath, () => {});
	}, [enabled, basePath]);
	return (
		<AccountTransportContext.Provider value={basePath}>
			<HostedOrganizationContext.Provider value={client}>
				{children}
			</HostedOrganizationContext.Provider>
		</AccountTransportContext.Provider>
	);
}

export function useHostedOrganizationClient() {
	return useContext(HostedOrganizationContext);
}

export async function selectHostedOrganization(
	client: AllAuthClient,
	organizationId: string | null,
) {
	const result = await client.organization.setActive({ organizationId });
	if (result.error) throw new Error(result.error.message);
	if (
		organizationId === null
			? result.data !== null
			: result.data?.id !== organizationId
	)
		throw new Error("The active organization could not be confirmed.");
	return result;
}

export const hostedUserInvitationsKey = [
	"hosted-organization",
	"user-invitations",
] as const;

export async function respondToHostedInvitation(
	client: AllAuthClient,
	invitationId: string,
	accept: boolean,
) {
	const result = await (accept
		? client.organization.acceptInvitation({ invitationId })
		: client.organization.rejectInvitation({ invitationId }));
	if (result.error) throw new Error(result.error.message);
	if (
		result.data?.invitation?.id !== invitationId ||
		result.data.invitation.status !== (accept ? "accepted" : "rejected")
	)
		throw new Error("The invitation response could not be confirmed.");
}
