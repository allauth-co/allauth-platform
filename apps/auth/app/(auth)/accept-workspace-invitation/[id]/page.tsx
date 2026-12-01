import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { getAuthEnvironment } from "@/lib/auth-environment";
import {
	requireWorkspacePrincipal,
	storedWorkspacePrincipal,
} from "@/lib/workspaces/authorization";
import {
	workspaceInvitationConsoleHref,
	workspaceInvitationSignInHref,
} from "@/lib/workspaces/invitation-navigation";

export default async function Page({
	params,
}: {
	params: Promise<{ id: string }>;
}) {
	const { id } = await params;
	const requestHeaders = await headers();
	const env = await getAuthEnvironment();
	const signedIn = await requireWorkspacePrincipal(requestHeaders, env)
		.then(async (principal) => {
			await storedWorkspacePrincipal(principal, env);
			return true;
		})
		.catch(() => false);
	redirect(
		signedIn
			? workspaceInvitationConsoleHref(id)
			: workspaceInvitationSignInHref(id),
	);
}
