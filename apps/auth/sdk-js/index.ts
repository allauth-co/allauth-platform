import type { AllAuthSessionTaskName } from "../sdk/client-core";
import { createBrowserClient } from "../sdk/client-core";
import { signInWithPopup } from "../sdk/oauth-popup";
import { createTenantBillingClient } from "../sdk/tenant-billing";

export type {
	AllAuthAgentTask,
	AllAuthClientError,
	AllAuthDeviceAccount,
	AllAuthDeviceSecurity,
	AllAuthInvitation,
	AllAuthOrganization,
	AllAuthOrganizationMember,
	AllAuthOrganizationRole,
	AllAuthPasskey,
	AllAuthPermissions,
	AllAuthProfileEmailRequest,
	AllAuthProfileEmails,
	AllAuthSession,
	AllAuthSessionState,
	AllAuthSessionTask,
	AllAuthSessionTaskName,
	AllAuthTaskEnrollment,
	AllAuthTaskScope,
	AllAuthTeam,
	AllAuthTeamMember,
	AllAuthTrustedDevice,
	AllAuthUser,
} from "../sdk/client-core";
export type { ClientResult } from "../sdk/client-query";
export { appCallback, appPath } from "../sdk/helpers";
export type {
	TenantBillingScope,
	TenantBillingState,
} from "../sdk/tenant-billing";

/** Configure a single same-origin application proxy. Credentials belong on the server. */
export interface AllAuthBrowserOptions {
	basePath?: string;
	onTwoFactorRedirect?: (methods?: string[]) => void;
	/** Pending sign-in requires a follow-up through sessionTasks.status(). */
	onSessionTaskRedirect?: (task?: AllAuthSessionTaskName) => void;
}

/** Use in the browser after hydration. No network traffic starts until the first request or subscription. */
export function createAllAuthClient(options: AllAuthBrowserOptions = {}) {
	if (typeof window === "undefined") {
		throw new Error(
			"Create an AllAuth browser client only after the page has loaded.",
		);
	}
	const { basePath = "/api/allauth", onTwoFactorRedirect = () => {} } = options;
	const {
		useSession,
		useListOrganizations,
		useActiveOrganization,
		useActiveMember,
		useActiveMemberRole,
		useListPasskeys,
		...client
	} = createBrowserClient(
		basePath,
		onTwoFactorRedirect,
		undefined,
		undefined,
		options.onSessionTaskRedirect,
	);
	return {
		...client,
		billing: createTenantBillingClient(basePath),
		/** Invoke from a click handler to let the browser open the provider window. */
		signInWithPopup: (input: { provider: string; callbackURL: string }) =>
			signInWithPopup(client, input, basePath),
	};
}

/** The framework-independent client returned by createAllAuthClient. */
export type AllAuthClient = ReturnType<typeof createAllAuthClient>;
