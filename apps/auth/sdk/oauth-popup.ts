import { proxyBasePath } from "./helpers";

type PopupClient = {
	signIn: {
		social: (
			input: PopupInput & {
				disableRedirect?: boolean;
				errorCallbackURL?: string;
			},
		) => Promise<{
			data: { redirect?: boolean; url?: string } | null;
			error: unknown;
		}>;
	};
	getSession: (input: {
		query: { disableCookieCache: true };
	}) => Promise<{ data: { session: { id: string } } | null; error: unknown }>;
};
type PopupInput = { provider: string; callbackURL: string };

/** A static completion page for both proxy and hosted flows. No credentials or scripts. */
export function popupCompletion() {
	return new Response("Return to your original window to continue.", {
		headers: {
			"content-type": "text/plain; charset=utf-8",
			"cache-control": "no-store",
			"content-security-policy":
				"default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
			"referrer-policy": "no-referrer",
			"x-content-type-options": "nosniff",
		},
	});
}

async function waitForReturn(popup: Window, completion: URL) {
	const deadline = Date.now() + 600_000;
	while (Date.now() < deadline) {
		if (popup.closed)
			throw new Error(
				"The sign-in window closed. Please try again in this tab.",
			);
		let current: string | undefined;
		try {
			current = popup.location.href;
		} catch {
			// The provider is cross-origin until the browser returns to this application.
		}
		if (current === completion.href) return;
		if (current?.startsWith(completion.href + "&error="))
			throw new Error("Sign-in could not be completed.");
		await new Promise((resolve) => setTimeout(resolve, 200));
	}
	throw new Error("The sign-in window timed out. Please try again.");
}

/** Call directly from a user gesture. A blocked popup falls back to full-page sign-in. */
export async function signInWithPopup(
	client: PopupClient,
	input: PopupInput,
	basePath?: string,
) {
	const origin = window.location.origin;
	const destination = new URL(input.callbackURL, origin);
	if (
		destination.origin !== origin ||
		destination.username ||
		destination.password
	)
		throw new Error("The sign-in destination must be in this app.");
	const completion = new URL(proxyBasePath(basePath) + "/popup-return", origin);
	completion.searchParams.set("attempt", crypto.randomUUID());
	const popup = window.open("", "_blank", "popup,width=520,height=680");
	if (!popup) {
		const result = await client.signIn.social({
			provider: input.provider,
			callbackURL: destination.href,
		});
		if (result.error || !result.data?.redirect)
			throw result.error ?? new Error("Sign-in could not be started.");
		return;
	}
	try {
		popup.opener = null;
		const response = await client.signIn.social({
			provider: input.provider,
			disableRedirect: true,
			callbackURL: completion.href,
			errorCallbackURL: completion.href,
		});
		if (response.error || !response.data?.url)
			throw response.error ?? new Error("Sign-in could not be started.");
		const authorization = new URL(response.data.url);
		if (
			authorization.username ||
			authorization.password ||
			(authorization.protocol !== "https:" &&
				!(
					authorization.protocol === "http:" &&
					["localhost", "127.0.0.1", "[::1]"].includes(authorization.hostname)
				))
		)
			throw new Error("Invalid sign-in URL.");
		popup.location.replace(authorization.href);
		await waitForReturn(popup, completion);
		const result = await client.getSession({
			query: { disableCookieCache: true },
		});
		if (result.error || !result.data?.session?.id)
			throw new Error("Your session could not be confirmed. Please try again.");
		window.location.assign(destination.href);
	} finally {
		popup.close();
	}
}
