"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useConfiguration } from "@/lib/configuration-client";
import {
	consoleReturnFromSearch,
	safeConsoleReturnTo,
} from "@/lib/console/user-menu-navigation";
import { hostedImpersonatingActor } from "@/lib/domains/hosted-header-session";
import { platformBrowserClient } from "./hosted-organization-client";
import { HostedUserMenu } from "./hosted-user-menu";
/** Shared account avatar and menu for the console, account pages and hosted portals. */
export function AllAuthUserMenu({
	consoleHref,
}: {
	/** Optional console destination retaining the current section and scope. */
	consoleHref?: string;
}) {
	const { data: session } = platformBrowserClient.useSession();
	const configuration = useConfiguration();
	const search = useSearchParams();
	const canOpenConsole = Boolean(
		configuration.data &&
			!configuration.data.realmName &&
			!configuration.data.broker &&
			session?.user.emailVerified &&
			!hostedImpersonatingActor(session),
	);
	const consoleReturnTo = canOpenConsole
		? consoleHref === undefined
			? consoleReturnFromSearch(search)
			: safeConsoleReturnTo(consoleHref)
		: null;
	if (!session) return <Link href="/sign-in">Sign in</Link>;
	return (
		<HostedUserMenu
			user={session.user}
			showConsole={canOpenConsole}
			consoleReturnTo={consoleReturnTo}
			signOutHref="/sign-out"
		/>
	);
}
