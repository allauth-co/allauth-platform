import { useSyncExternalStore } from "react";
import { createBrowserClient } from "./client-core";
import sdkPackage from "./package.json";

export type * from "./client-core";

/** Create the React client and bind its queries to React's subscription lifecycle. */
export function createAllAuthClient(
	basePath: string,
	onTwoFactorRedirect: (methods?: string[]) => void,
) {
	return createBrowserClient(
		basePath,
		onTwoFactorRedirect,
		useSyncExternalStore,
		sdkPackage.version,
	);
}
