export type TenantBillingState =
	| { enabled: false }
	| {
			enabled: true;
			status: string;
			active: boolean;
			canManage: boolean;
			canCheckout: boolean;
			canOpenPortal: boolean;
			plans: {
				code: string;
				label: string;
				perSeat?: boolean;
				trialDays?: number;
				entitlements?: string[];
			}[];
			entitlements?: string[];
			requiredSeats?: number;
			purchasedSeats?: number | null;
			trialEnd?: string;
			plan: string | null;
			periodEnd: string | null;
			checkedAt: string | null;
	  };
export type TenantBillingScope = { organizationId?: string };

/** Signed-in browser client. Billing subjects are derived from the current session and organization membership. */
export function createTenantBillingClient(basePath = "/api/allauth") {
	if (!/^\/[\w-]+(?:\/[\w-]+)*\/?$/.test(basePath))
		throw new Error("Use a local AllAuth proxy path.");
	const path = basePath.replace(/\/$/, "") + "/sdk/tenant-billing";
	async function send<T>(
		action: string,
		params: Record<string, unknown> = {},
	): Promise<T> {
		const response = await fetch(path, {
			method: "POST",
			credentials: "same-origin",
			cache: "no-store",
			redirect: "error",
			headers: {
				"content-type": "application/json",
				accept: "application/json",
			},
			body: JSON.stringify({ ...params, action }),
		});
		const data: unknown = await response.json();
		if (!response.ok || !data || typeof data !== "object")
			throw new Error(
				"Billing is unavailable. Check your session and try again.",
			);
		return data as T;
	}
	return {
		state: (scope: TenantBillingScope = {}) =>
			send<TenantBillingState>("state", scope),
		refresh: (scope: TenantBillingScope = {}) =>
			send<TenantBillingState>("refresh", scope),
		checkout: (plan: string, scope: TenantBillingScope = {}) =>
			send<{ url: string | null }>("checkout", { ...scope, plan }),
		portal: (scope: TenantBillingScope = {}) =>
			send<{ url: string }>("portal", scope),
		check: (feature: string, scope: TenantBillingScope = {}) =>
			send<{ allowed: boolean }>("check", { ...scope, feature }),
		/** Call after verification only when the user has opted in to conversion attribution. */
		trackSignup: (input: { clickId: string; consent: true }) =>
			send<{ queued: boolean }>("lead", input),
	};
}
