"use client";

import type { FormEvent } from "react";
import { useEffect, useRef, useState } from "react";
import { proxyBasePath } from "./helpers";

type Readiness = {
	sms: boolean;
	smsSecondFactor: boolean;
	phoneSignUp: boolean;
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
						smsSecondFactor: data.smsSecondFactor === true,
						phoneSignUp: data.phoneSignUp === true,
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
	useEffect(() => {
		if (!status?.challenge) setToken("");
	}, [status?.challenge]);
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
	return useActionChallenge(basePath, enabled, "register");
}

/** Render a separate SMS challenge. Pass fetchOptions only to phone.sendCode and reset after each attempt. */
export function useSmsChallenge(basePath: string, enabled = true) {
	return useActionChallenge(basePath, enabled, "sms");
}

function useActionChallenge(
	basePath: string,
	enabled: boolean,
	action: "register" | "sms",
) {
	const [retry, reload] = useState(0);
	const status = useStatus(basePath, retry, enabled);
	const challenge = useChallenge(enabled ? status : undefined, action);
	if (!enabled) return { ...challenge, token: "", fetchOptions: undefined };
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
	if (
		!status ||
		(complete
			? !status.sms || status.smsSecondFactor
			: !status.sms && !status.smsSecondFactor && !status.suffix)
	)
		return null;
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
						: status.smsSecondFactor
							? "Verify a phone to receive a second sign-in code by SMS."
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
						<p>
							{status.smsSecondFactor
								? "Remove this number from your account?"
								: "Remove this number and disable SMS sign-in for this account?"}
						</p>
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

type SmsCode = { id: string; code: string };
type SmsProps = { basePath: string; disabled?: boolean };
type SmsFactorProps = SmsProps & { suffix: string } & (
		| { complete: (result: unknown) => void | Promise<void> }
		| { verify: (input: SmsCode) => Promise<void> }
	);

/** Ask for the enrolled number, send a challenge and continue the pending sign-in. */
export function SmsFactor(props: SmsFactorProps) {
	const [version, setVersion] = useState(0);
	const status = useStatus(props.basePath, version);
	if (status === undefined) return <p role="status">Loading SMS options…</p>;
	if (!status?.smsSecondFactor || !status.sms || !/^\d{4}$/.test(props.suffix))
		return (
			<button
				type="button"
				className="allauth-secondary"
				onClick={() => setVersion((value) => value + 1)}
			>
				Retry SMS options
			</button>
		);
	return (
		<PhoneProof
			key={props.basePath + ":" + props.suffix}
			basePath={props.basePath}
			status={status}
			disabled={props.disabled}
			suffix={props.suffix}
			verify={async (input, signal) => {
				if ("verify" in props) return props.verify(input);
				const result = await submit(
					props.basePath,
					"session-tasks/verify-sms",
					input,
					undefined,
					signal,
				);
				if (!signal.aborted) await props.complete(result);
			}}
		/>
	);
}

function PhoneProof({
	basePath,
	status,
	disabled,
	suffix,
	verify,
}: SmsProps & {
	status: Readiness;
	suffix?: string;
	verify: (input: SmsCode, signal: AbortSignal) => Promise<void>;
}) {
	const [id, setId] = useState("");
	const [phone, setPhone] = useState("");
	const [code, setCode] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState("");
	const active = useRef<AbortController | null>(null);
	const bot = useChallenge(status, "sms");
	useEffect(
		() => () => {
			active.current?.abort();
			active.current = null;
		},
		[],
	);
	async function handle(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (active.current || disabled || (!id && bot.blocked)) return;
		const controller = new AbortController();
		active.current = controller;
		setBusy(true);
		setError("");
		try {
			if (id) await verify({ id, code }, controller.signal);
			else {
				const result = await submit(
					basePath,
					"phone-number/send-otp",
					{
						phone: phone.trim(),
						purpose: suffix ? "second-factor" : "sign-up",
					},
					bot.token,
					controller.signal,
				);
				if (controller.signal.aborted) return;
				if (typeof result.id !== "string" || !result.id)
					throw new Error("SMS verification is unavailable.");
				setId(result.id);
				setPhone("");
			}
		} catch (cause) {
			if (!controller.signal.aborted)
				setError(
					cause instanceof Error
						? cause.message
						: "SMS verification could not be completed.",
				);
		} finally {
			if (active.current === controller) {
				active.current = null;
				if (!id) bot.reset();
				setCode("");
				setBusy(false);
			}
		}
	}
	return (
		<form className="allauth-auth-form" onSubmit={handle}>
			{!id ? (
				<>
					<p>
						{suffix
							? "Enter the phone number ending in " +
								suffix +
								" to receive a sign-in code."
							: "Verify your phone, then confirm an email address to finish creating your account."}
					</p>
					<label className="allauth-field">
						Phone with country code
						<input
							key="phone"
							type="tel"
							autoComplete="tel"
							required
							maxLength={16}
							placeholder="+61400000000"
							value={phone}
							disabled={busy || disabled}
							onChange={(event) => setPhone(event.target.value)}
						/>
					</label>
					{bot.field}
				</>
			) : (
				<>
					<p>
						If the number is eligible, check your phone for the text message.
					</p>
					<label className="allauth-field">
						SMS code
						<input
							key="code"
							required
							inputMode="numeric"
							autoComplete="one-time-code"
							pattern="[0-9]{4,10}"
							maxLength={10}
							value={code}
							disabled={busy || disabled}
							onChange={(event) => setCode(event.target.value)}
						/>
					</label>
				</>
			)}
			{error && (
				<p role="alert" className="allauth-error">
					{error}
				</p>
			)}
			<button
				type="submit"
				className="allauth-primary"
				disabled={disabled || busy || (!id && bot.blocked)}
			>
				{id ? "Verify SMS code" : "Send SMS code"}
			</button>
			{id && (
				<button
					type="button"
					className="allauth-secondary"
					disabled={disabled || busy}
					onClick={() => {
						setCode("");
						setId("");
						setError("");
					}}
				>
					Enter phone again
				</button>
			)}
		</form>
	);
}

/** Mount only after checking project registration settings and collecting any required terms agreement. */
export function PhoneSignUp({
	basePath,
	disabled,
	cancel,
	onOpen,
	complete,
}: SmsProps & {
	cancel: () => void;
	onOpen?: () => void;
	complete: (result: { sessionTaskRedirect?: boolean }) => void | Promise<void>;
}) {
	const status = useStatus(basePath, 0);
	const [open, setOpen] = useState(false);
	const [id, setId] = useState("");
	const [busy, setBusy] = useState(false);
	function reset() {
		setId("");
		setOpen(false);
		cancel();
	}
	if (!status?.phoneSignUp || !status.sms) return null;
	if (!open)
		return (
			<button
				type="button"
				className="allauth-secondary"
				disabled={disabled}
				onClick={() => {
					onOpen?.();
					setOpen(true);
				}}
			>
				Sign up with SMS
			</button>
		);
	return (
		<section className="allauth-stack" aria-label="Sign up with SMS">
			{id ? (
				<PhoneRegistration
					key={id}
					basePath={basePath}
					status={status}
					id={id}
					complete={complete}
					disabled={disabled || busy}
					setBusy={setBusy}
				/>
			) : (
				<PhoneProof
					basePath={basePath}
					status={status}
					disabled={disabled || busy}
					verify={async (input, signal) => {
						const result = await submit(
							basePath,
							"phone-number/confirm-sign-up",
							input,
							undefined,
							signal,
						);
						if (signal.aborted) return;
						if (result.verified !== true)
							throw new Error("Your phone could not be verified.");
						setId(input.id);
					}}
				/>
			)}
			<button
				type="button"
				className="allauth-secondary"
				disabled={disabled || busy}
				onClick={reset}
			>
				Cancel
			</button>
		</section>
	);
}

function PhoneRegistration({
	basePath,
	status,
	id,
	complete,
	disabled,
	setBusy,
}: SmsProps & {
	status: Readiness;
	id: string;
	complete: (result: { sessionTaskRedirect?: boolean }) => void | Promise<void>;
	setBusy: (busy: boolean) => void;
}) {
	const [name, setName] = useState("");
	const [email, setEmail] = useState("");
	const [otp, setOtp] = useState("");
	const [sent, setSent] = useState(false);
	const [confirmed, setConfirmed] = useState(false);
	const [error, setError] = useState("");
	const bot = useChallenge(status, "register");
	const active = useRef<AbortController | null>(null);
	useEffect(
		() => () => {
			active.current?.abort();
			active.current = null;
		},
		[],
	);
	async function handle(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		if (active.current || disabled || (sent && bot.blocked)) return;
		const controller = new AbortController();
		active.current = controller;
		setError("");
		setBusy(true);
		try {
			if (!sent) {
				const result = await submit(
					basePath,
					"email-otp/send-verification-otp",
					{ email: email.trim(), type: "sign-in" },
					undefined,
					controller.signal,
				);
				if (controller.signal.aborted) return;
				if (result.success !== true)
					throw new Error("Email verification could not start.");
				setSent(true);
				return;
			}
			const result = await submit(
				basePath,
				"sign-up/phone-number",
				{ id, email: email.trim(), name: name.trim(), otp },
				bot.token,
				controller.signal,
			);
			if (controller.signal.aborted) return;
			if (result.sessionTaskRedirect === true) {
				setConfirmed(true);
				return await complete({ sessionTaskRedirect: true });
			}
			const { session, user } = result;
			if (
				!session ||
				typeof session !== "object" ||
				!("id" in session) ||
				typeof session.id !== "string" ||
				!session.id ||
				!("userId" in session) ||
				!user ||
				typeof user !== "object" ||
				!("id" in user) ||
				typeof user.id !== "string" ||
				!user.id ||
				session.userId !== user.id
			)
				throw new Error("Account creation could not be confirmed.");
			setConfirmed(true);
			await complete({});
		} catch (cause) {
			if (!controller.signal.aborted)
				setError(
					cause instanceof Error
						? cause.message
						: "Account creation could not be completed.",
				);
		} finally {
			if (active.current === controller) {
				active.current = null;
				if (sent) bot.reset();
				setOtp("");
				setBusy(false);
			}
		}
	}
	if (confirmed)
		return error ? (
			<p role="alert">{error}</p>
		) : (
			<p role="status">Continuing sign-in…</p>
		);
	return (
		<form className="allauth-auth-form" onSubmit={handle}>
			{sent ? (
				<>
					<p>Enter the six-digit code sent to {email.trim()}.</p>
					<label className="allauth-field">
						Email code
						<input
							key="email-code"
							value={otp}
							onChange={(event) => setOtp(event.target.value)}
							inputMode="numeric"
							autoComplete="one-time-code"
							required
							pattern="[0-9]{6}"
							maxLength={6}
							disabled={disabled}
						/>
					</label>
					{bot.field}
				</>
			) : (
				<>
					<p>
						Phone verified. Confirm your email to finish creating your account.
					</p>
					<label className="allauth-field">
						Full name
						<input
							key="name"
							autoComplete="name"
							value={name}
							onChange={(event) => setName(event.target.value)}
							required
							maxLength={200}
							disabled={disabled}
						/>
					</label>
					<label className="allauth-field">
						Email address
						<input
							key="email"
							type="email"
							autoComplete="email"
							value={email}
							onChange={(event) => setEmail(event.target.value)}
							required
							maxLength={320}
							disabled={disabled}
						/>
					</label>
				</>
			)}
			{error && (
				<p role="alert" className="allauth-error">
					{error}
				</p>
			)}
			<button
				type="submit"
				className="allauth-primary"
				disabled={disabled || !name.trim() || (sent && bot.blocked)}
			>
				{sent ? "Create account" : "Send email code"}
			</button>
			{sent && (
				<button
					type="button"
					className="allauth-secondary"
					disabled={disabled}
					onClick={() => {
						setSent(false);
						setError("");
						setOtp("");
						bot.reset();
					}}
				>
					Change email
				</button>
			)}
		</form>
	);
}
