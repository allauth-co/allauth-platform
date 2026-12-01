"use client";

import { useParams } from "next/navigation";
import { useHostedOrganizationClient } from "@/components/hosted-organization-client";
import { HostedProjectInvitation } from "@/components/hosted-project-invitation";

export default function Page() {
	const { id } = useParams<{ id: string }>();
	const hosted = useHostedOrganizationClient();
	return hosted ? (
		<HostedProjectInvitation key={id} client={hosted} invitationId={id} />
	) : null;
}
