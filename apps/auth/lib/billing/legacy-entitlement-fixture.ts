import type { DBAdapter } from "@better-auth/core/db/adapter";
import type { BetterAuthOptions } from "better-auth";
import { withCommercialLimitErrors } from "./entitlements";

const guardedAdapters = new WeakSet<object>();
/** Install after adapter creation so native, support and transactional routes share guard errors. */
export function guardCommercialAdapter<Options extends BetterAuthOptions>(
	adapter: DBAdapter<Options>,
): void {
	if (guardedAdapters.has(adapter)) return;
	// The wrapper forwards arguments/results verbatim, including both create type parameters.
	adapter.create = withCommercialLimitErrors(
		adapter.create,
	) as typeof adapter.create;
	adapter.update = withCommercialLimitErrors(
		adapter.update,
	) as typeof adapter.update;
	adapter.transaction = withCommercialLimitErrors(adapter.transaction);
	guardedAdapters.add(adapter);
}
