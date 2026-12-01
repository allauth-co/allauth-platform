"use client";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { localNavigation } from "@/lib/auth-navigation";
import { useConfiguration } from "@/lib/configuration-client";
import { consoleReturnFromSearch } from "@/lib/console/user-menu-navigation";
import {
	hostedImpersonatingActor,
	stopHostedImpersonation,
} from "@/lib/domains/hosted-header-session";
import type { AllAuthClient } from "@/sdk/client";
import { AccountHeader } from "./account-header";
import {
	useAccountBasePath,
	useHostedOrganizationClient,
} from "./hosted-organization-client";
import { HostedOrganizationSwitcher } from "./hosted-organizations";
import { HostedUserMenu } from "./hosted-user-menu";

export function HostedAccountHeader() {
	const client = useHostedOrganizationClient();
	return client ? <HostedHeader client={client} /> : null;
}

function HostedHeader({ client }: { client: AllAuthClient }) {
	const { data } = client.useSession();
	const basePath = useAccountBasePath();
	const { data: configuration } = useConfiguration();
	const pathname = usePathname();
	const search = useSearchParams();
	// The error page supplies its own realm-verified retry link.
	const params = new URLSearchParams(
		pathname === "/auth-error" ? undefined : search.toString(),
	);
	const signInHref =
		localNavigation("/sign-in", "https://allauth.invalid", params) ??
		"/sign-in";
	const signOutHref =
		localNavigation("/sign-out", "https://allauth.invalid", params) ??
		"/sign-out";
	const actor = hostedImpersonatingActor(data);
	const showConsole = Boolean(
		configuration &&
			!configuration.realmName &&
			!configuration.broker &&
			data?.user.emailVerified &&
			!actor,
	);
	return (
		<AccountHeader
			session={
				data ? { user: data.user, session: { impersonatedBy: actor } } : null
			}
			allowConsole={showConsole}
			signIn={
				<Link href={signInHref} className="account-sign-in-link">
					Sign in
				</Link>
			}
			accountMenu={
				data && (
					<HostedUserMenu
						user={data.user}
						signOutHref={signOutHref}
						showConsole={showConsole}
						consoleReturnTo={
							showConsole ? consoleReturnFromSearch(search) : null
						}
					/>
				)
			}
			organizationSwitcher={<HostedOrganizationSwitcher client={client} />}
			stopImpersonation={
				actor ? () => stopHostedImpersonation(actor, basePath) : undefined
			}
		/>
	);
}
