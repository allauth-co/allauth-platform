import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import { ConsoleShell } from "@/components/console/shell";
import { getAuthEnvironment } from "@/lib/auth-environment";
import {
	requireWorkspacePrincipal,
	storedWorkspacePrincipal,
} from "@/lib/workspaces/authorization";

export default async function Layout({
	children,
}: {
	children: React.ReactNode;
}) {
	const requestHeaders = await headers();
	const env = await getAuthEnvironment();
	const session = await requireWorkspacePrincipal(requestHeaders, env)
		.then(async (principal) => {
			await storedWorkspacePrincipal(principal, env);
			return principal;
		})
		.catch(() => null);
	if (!session) redirect("/sign-in?callbackUrl=%2Fadmin%2Fworkspaces");
	return (
		<Suspense
			fallback={<div className="p-8 text-sm">Loading administration…</div>}
		>
			<ConsoleShell userName={session.user.name}>{children}</ConsoleShell>
		</Suspense>
	);
}
