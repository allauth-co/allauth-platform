"use client";

import type { FormEvent } from "react";
import { useEffect, useRef, useState } from "react";
import { proxyBasePath } from "./helpers";

type Readiness = {
	sms: boolean;
	suffix: string | null;
	challenge: boolean;
	siteKey: string | null;
};
type Completion = {
	twoFactorRedirect?: boolean;
	twoFactorMethods?: string[];
	sessionTaskRedirect?: boolean;
};
type Widget = {
	render: (node: HTMLElement, options: Record<string, unknown>) => string;
	remove: (id: string) => void;
};

async function submit(
	basePath: string,
	operation: string,
	body: unknown,
	token?: string,
	signal?: AbortSignal,
) {
	const result = await fetch(proxyBasePath(basePath) + "/" + operation, {
		method: "POST",
		cache: "no-store",
		credentials: "same-origin",
		redirect: "error",
		signal,
		headers: {
			"content-type": "application/json",
			accept: "application/json",
			...(token && { "x-allauth-challenge": token }),
		},
		body: JSON.stringify(body),
	});
	const data: unknown = await result.json().catch(() => null);
	if (!data || typeof data !== "object")
		throw new Error("This sign-in method is unavailable.");
	const response = data as Record<string, unknown>;
	if (!result.ok)
		throw new Error(
			typeof response.message === "string"
				? response.message
				: "Try another sign-in method.",
		);
	return response;
}

function useStatus(basePath: string, version: number, enabled = true) {
	const [status, setStatus] = useState<Readiness | null>();
	useEffect(() => {
		setStatus(undefined);
		if (!enabled) return;
		const controller = new AbortController();
		const timeout = setTimeout(() => {
			controller.abort();
			setStatus(null);
		}, 8000);
		void submit(
			basePath,
			"phone-number/status",
			{},
			undefined,
			controller.signal,
		)
			.then((data) => {
				if (!controller.signal.aborted)
					setStatus({
						sms: data.sms === true,
						challenge: data.challenge === true,
						suffix:
							typeof data.suffix === "string" && /^\d{4}$/.test(data.suffix)
								? data.suffix
								: null,
						siteKey: typeof data.siteKey === "string" ? data.siteKey : null,
					});
			})
			.catch(() => {
				if (!controller.signal.aborted) setStatus(null);
			})
			.finally(() => clearTimeout(timeout));
		return () => {
			clearTimeout(timeout);
			controller.abort();
		};
	}, [basePath, version, enabled]);
	return status;
}

function Turnstile({
	siteKey,
	action,
	onChange,
}: {
	siteKey: string;
	action: string;
	onChange: (value: string) => void;
}) {
	const container = useRef<HTMLDivElement>(null);
	const [error, setError] = useState(false);
	useEffect(() => {
		const source =
			"https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
		const existing = document.querySelector<HTMLScriptElement>(
			'script[src="' + source + '"]',
		);
		const script = existing ?? document.createElement("script");
		const browser = window as Window & { turnstile?: Widget };
		let id: string | undefined;
		let active = true;
		function fail() {
			if (active) {
				onChange("");
				setError(true);
			}
		}
		function render() {
			if (!active || !container.current || !browser.turnstile) return;
			try {
				id = browser.turnstile.render(container.current, {
					sitekey: siteKey,
					action,
					size: "flexible",
					callback: (value: string) => {
						if (active) {
							onChange(value);
							setError(false);
						}
					},
					"error-callback": fail,
					"expired-callback": () => {
						if (active) onChange("");
					},
				});
			} catch {
				fail();
			}
		}
		script.addEventListener("load", render);
		script.addEventListener("error", fail);
		if (browser.turnstile) render();
		else if (!existing) {
			script.src = source;
			script.async = true;
			document.head.appendChild(script);
		}
		const timer = setTimeout(() => {
			if (!id) fail();
		}, 15000);
		return () => {
			active = false;
			clearTimeout(timer);
			script.removeEventListener("load", render);
			script.removeEventListener("error", fail);
			if (id) browser.turnstile?.remove(id);
		};
	}, [siteKey, action, onChange]);
	return (
		<>
			<div ref={container} />
			{error && (
				<p role="alert">
					The bot check could not load. Reload this page or try another sign-in
					method.
				</p>
			)}
		</>
	);
}

function useChallenge(
	status: Readiness | null | undefined,
	action: "register" | "sms",
) {
	const [token, setToken] = useState("");
	const [version, setVersion] = useState(0);
	return {
		field: !status?.challenge ? null : status.siteKey ? (
			<Turnstile
				key={version}
				siteKey={status.siteKey}
				action={action}
				onChange={setToken}
			/>
		) : (
			<p role="status">
				Bot checks are unavailable. Choose another sign-in method.
			</p>
		),
		blocked: Boolean(status?.challenge && !token),
		token,
		reset() {
			setToken("");
			setVersion((value) => value + 1);
		},
	};
}

/** Render the registration challenge inside an email sign-up form and pass fetchOptions to signUp.email. */
export function useRegistrationChallenge(basePath: string, enabled = true) {
	const [retry, reload] = useState(0);
	const status = useStatus(basePath, retry, enabled);
	const challenge = useChallenge(status, "register");
	if (enabled && !status)
		return {
			...challenge,
			blocked: true,
			field:
				status === null ? (
					<div role="alert">
						Could not load the required bot check.{" "}
						<button type="button" onClick={() => reload((value) => value + 1)}>
							Retry bot check
						</button>
					</div>
				) : (
					<p role="status">Loading bot check…</p>
				),
			fetchOptions: undefined,
		};
	return {
		...challenge,
		fetchOptions: challenge.token
			? { headers: { "x-allauth-challenge": challenge.token } }
			: undefined,
	};
}

function PhoneForm({
	basePath,
	complete,
}: {
	basePath: string;
	complete?: (result: Completion) => void | Promise<void>;
}) {
	const [version, setVersion] = useState(0);
	const status = useStatus(basePath, version);
	const bot = useChallenge(status, "sms");
	const [open, setOpen] = useState(false);
	const [busy, setBusy] = useState(false);
	const [id, setId] = useState("");
	const [error, setError] = useState("");
	if (status === null)
		return (
			<button
				type="button"
				className="allauth-secondary"
				onClick={() => setVersion((value) => value + 1)}
			>
				Retry SMS options
			</button>
		);
	if (!status || (!status.sms && (complete || !status.suffix))) return null;
	const enrolled = !complete && status.suffix;
	function reset() {
		setOpen(false);
		setId("");
		setError("");
		bot.reset();
	}
	async function handle(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (busy) return;
		const fields = new FormData(event.currentTarget);
		setBusy(true);
		setError("");
		try {
			if (enrolled) {
				await submit(basePath, "phone-number/remove", {});
			} else if (!id) {
				const response = await submit(
					basePath,
					"phone-number/send-otp",
					{
						phone: String(fields.get("phone")).trim(),
						purpose: complete ? "sign-in" : "enroll",
					},
					bot.token,
				);
				if (typeof response.id !== "string")
					throw new Error("Try again later.");
				setId(response.id);
				return;
			} else {
				const result = await submit(
					basePath,
					complete ? "sign-in/phone-number" : "phone-number/verify",
					{ id, code: fields.get("code") },
				);
				if (complete) {
					if (result.sessionTaskRedirect === true)
						await complete({ sessionTaskRedirect: true });
					else if (result.twoFactorRedirect === true) {
						const methods = Array.isArray(result.twoFactorMethods)
							? result.twoFactorMethods.filter(
									(method): method is string => typeof method === "string",
								)
							: undefined;
						await complete({
							twoFactorRedirect: true,
							twoFactorMethods: methods,
						});
					} else if (
						result.user &&
						typeof result.user === "object" &&
						"id" in result.user
					)
						await complete({});
					else throw new Error("Sign-in could not be confirmed.");
					return;
				}
			}
			reset();
			setVersion((value) => value + 1);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Try again later.");
		} finally {
			bot.reset();
			setBusy(false);
		}
	}
	return (
		<section className="allauth-stack" aria-label="SMS sign-in">
			{!complete && (
				<p>
					{enrolled
						? "Verified phone ending in " + enrolled
						: "Verify a phone to sign in with SMS. This does not change MFA or account recovery."}
				</p>
			)}
			{!open ? (
				<button
					type="button"
					className="allauth-secondary"
					onClick={() => setOpen(true)}
				>
					{complete
						? "Sign in with SMS"
						: enrolled
							? "Remove phone"
							: "Verify a phone"}
				</button>
			) : (
				<form className="allauth-auth-form" onSubmit={handle}>
					{enrolled ? (
						<p>Remove this number and disable SMS sign-in for this account?</p>
					) : id ? (
						<>
							<p>
								If this number is eligible, enter the code sent to your phone
								within five minutes.
							</p>
							<label className="allauth-field">
								SMS code
								<input
									key="code"
									name="code"
									inputMode="numeric"
									autoComplete="one-time-code"
									pattern="[0-9]{4,10}"
									required
								/>
							</label>
						</>
					) : (
						<>
							<label className="allauth-field">
								Phone with country code
								<input
									key="phone"
									name="phone"
									type="tel"
									autoComplete="tel"
									placeholder="+61400000000"
									maxLength={16}
									required
								/>
							</label>
							{bot.field}
						</>
					)}
					{error && (
						<p role="alert" className="allauth-error">
							{error}
						</p>
					)}
					<button
						className="allauth-primary"
						type="submit"
						disabled={busy || (!id && !enrolled && bot.blocked)}
					>
						{enrolled
							? "Confirm removal"
							: id
								? "Verify code"
								: "Send SMS code"}
					</button>
					<button
						type="button"
						className="allauth-secondary"
						disabled={busy}
						onClick={reset}
					>
						Cancel
					</button>
				</form>
			)}
		</section>
	);
}

/** Sign in an existing user. Continue the server's MFA challenge before navigating. */
export function PhoneSignIn({
	basePath,
	complete,
}: {
	basePath: string;
	complete: (result: Completion) => void | Promise<void>;
}) {
	return <PhoneForm key={basePath} basePath={basePath} complete={complete} />;
}

/** Verify or remove a number on a freshly authenticated account. */
export function PhoneSettings({ basePath }: { basePath: string }) {
	return <PhoneForm key={basePath} basePath={basePath} />;
}
