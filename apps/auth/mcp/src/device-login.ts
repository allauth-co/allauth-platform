import { request as requestHTTP } from "node:http";
import { request as requestHTTPS } from "node:https";
import { Readable } from "node:stream";
import * as z from "zod";
import { createClient, fetchJSON, normalizeBaseURL } from "./client.js";
import {
	clearPendingDeviceMfa,
	credentialFilePath,
	deviceMfaLifetimeMs,
	loadPendingDeviceMfa,
	removePendingDeviceMfa,
	saveCredentials,
	savePendingDeviceMfa,
	validateCookie,
} from "./credentials.js";
import type { PendingDeviceMfa } from "./credentials.js";
import { publicError, publicErrorMessage, requestError, requestFailure, retryAfterMs } from "./errors.js";
import { promptMFAMethod, terminalPrompt, updateCookieJar } from "./login.js";

export interface DeviceLoginOptions {
	baseURL?: string;
	credentialsFile?: string;
	fetch?: typeof globalThis.fetch;
	/** Used only when the approving account requires a native TOTP/recovery challenge. */
	prompt?: (label: string, secret?: boolean) => Promise<string>;
	/** Receives only the public approval URL and user code, never device or access tokens. */
	notify?: (message: string) => void;
	/** A polling clock may be injected for deterministic tests or embedding. */
	sleep?: (milliseconds: number) => Promise<void>;
	now?: () => number;
	signal?: AbortSignal;
	/** Per-request timeout; the server's approval expiry still bounds the complete flow. */
	timeoutMs?: number;
	/** Discard a pending local MFA challenge and request a fresh device approval. */
	restart?: boolean;
}

const codeResponse = z
	.object({
		device_code: z.string().min(16).max(4096),
		user_code: z.string().regex(/^[A-Za-z0-9-]{1,64}$/),
		verification_uri: z.url().max(2048),
		verification_uri_complete: z.url().max(2048).optional(),
		expires_in: z.number().int().min(1).max(3600),
		interval: z.number().int().min(1).max(60).default(5),
	})
	.strict();
const tokenResponse = z
	.object({
		access_token: z.string().min(1).max(8192),
		token_type: z.literal("Bearer"),
		expires_in: z.number().int().min(1).max(31536000),
		scope: z.string().max(4096),
	})
	.strict();
const tokenError = z.object({
	error: z.enum([
		"authorization_pending",
		"slow_down",
		"expired_token",
		"access_denied",
		"invalid_request",
		"invalid_grant",
	]),
});
const mfaResponse = z
	.object({
		twoFactorRedirect: z.literal(true),
		twoFactorMethods: z
			.array(z.enum(["totp", "otp"]))
			.max(4)
			.optional(),
	})
	.strict();

const cookieHeader = (jar: Map<string, string>) =>
	[...jar].map(([name, value]) => `${name}=${value}`).join("; ");
const hasSessionCookie = (jar: Map<string, string>) =>
	[...jar.keys()].some((name) => name.endsWith(".session_token"));
const incorrectMfaCodes = ["INVALID_CODE", "INVALID_BACKUP_CODE"];
const newLogin = "Start a new device login to try again. No credentials were saved.";
const resumeLogin = "While the challenge is active, run login again to resume MFA. No credentials were saved.";

async function completeMFA(
	pending: PendingDeviceMfa,
	baseURL: string,
	options: DeviceLoginOptions,
	timeoutMs: number,
	notify: (message: string) => void,
): Promise<string> {
	const now = options.now || Date.now;
	const prompt = options.prompt || terminalPrompt;
	async function checkChallenge() {
		cancelled(options.signal);
		if (now() >= pending.expiresAt) {
			await removePendingDeviceMfa(pending.file);
			throw publicError(`The AllAuth MFA challenge expired. ${newLogin}`);
		}
	}
	let method: Awaited<ReturnType<typeof promptMFAMethod>>;
	try {
		cancelled(options.signal);
		method = await promptMFAMethod(prompt);
	} catch (error) {
		throw publicError(`${publicErrorMessage(error) || "AllAuth MFA was interrupted."} ${resumeLogin}`);
	}
	const url = new URL(method === "recovery" ? "/api/auth/two-factor/verify-backup-code" : "/api/auth/two-factor/verify-totp", baseURL);
	for (let attempt = 0; attempt < 3; attempt++) {
		await checkChallenge();
		let code: string;
		try {
			code = (await prompt(method === "recovery" ? "Recovery code (used once): " : "Authenticator code: ", true)).trim();
		} catch (error) {
			throw publicError(`${publicErrorMessage(error) || "AllAuth MFA was interrupted."} ${resumeLogin}`);
		}
		await checkChallenge();
		if (!code || code.length > 128) {
			notify("Enter one authenticator or recovery code.");
			continue;
		}
		const jar = new Map<string, string>();
		try {
			const result = await fetchJSON(
				url,
				{
					method: "POST",
					headers: {
						Accept: "application/json",
						"Content-Type": "application/json",
						Cookie: pending.cookie,
						Origin: baseURL,
					},
					body: JSON.stringify({ code, trustDevice: false }),
				},
				{ fetch: options.fetch, timeoutMs: Math.min(timeoutMs, pending.expiresAt - now()), maxResponseBytes: 16384, errorCodes: incorrectMfaCodes },
				(headers) => updateCookieJar(jar, headers),
			);
			if (mfaResponse.safeParse(result).success || !hasSessionCookie(jar))
				throw publicError("AllAuth did not issue a completed management session cookie after MFA.");
		} catch (error) {
			const failure = requestFailure(error);
			// The service may have completed MFA and sent its signed cookie before the
			// response body was interrupted. Use the normal workspace admission check.
			if (!failure?.retryable || !hasSessionCookie(jar)) {
				if (failure?.code) {
					notify("AllAuth rejected that MFA code. Try again.");
					continue;
				}
				const message = publicErrorMessage(error) || "AllAuth MFA could not be completed.";
				if (failure?.retryable) throw publicError(`${message} ${resumeLogin}`);
				await removePendingDeviceMfa(pending.file);
				throw publicError(`${message} ${newLogin}`);
			}
		}
		await removePendingDeviceMfa(pending.file);
		for (const name of jar.keys()) if (name.endsWith(".two_factor")) jar.delete(name);
		return validateCookie(cookieHeader(jar));
	}
	throw publicError(`AllAuth MFA still needs a valid code. ${resumeLogin}`);
}

function cancelled(signal?: AbortSignal): void {
	if (signal?.aborted)
		throw publicError(
			"AllAuth device login was cancelled. No credentials were saved.",
		);
}

function verificationURL(
	value: string,
	baseURL: string,
	userCode: string,
	deviceCode: string,
): string {
	try {
		const url = new URL(value);
		if (
			url.origin !== baseURL ||
			url.username ||
			url.password ||
			url.hash ||
			/[\x00-\x20\x7f]/.test(value) ||
			decodeURIComponent(value).includes(deviceCode)
		)
			throw new Error();
		for (const [key, entry] of url.searchParams)
			if (key !== "user_code" || entry !== userCode) throw new Error();
		return url.href;
	} catch {
		throw publicError(
			"AllAuth returned an unsafe verification URL. No device approval link was displayed.",
		);
	}
}

// Node fetch injects Sec-Fetch-Mode even when absent from init.headers. Native device
// redemption deliberately excludes browser fetch metadata, so use the server HTTP
// transport here rather than weakening the service's server-request boundary.
const deviceFetch: typeof globalThis.fetch = async (input, init) => {
	const url =
		input instanceof URL
			? input
			: new URL(typeof input === "string" ? input : input.url);
	if (init?.body !== undefined && typeof init.body !== "string")
		throw publicError(
			"The AllAuth device protocol requires a JSON request body.",
		);
	return new Promise<Response>((resolve, reject) => {
		const request = (url.protocol === "https:" ? requestHTTPS : requestHTTP)(
			url,
			{
				method: init?.method || "GET",
				headers: Object.fromEntries(new Headers(init?.headers)),
				signal: init?.signal || undefined,
			},
			(incoming) => {
				const headers = new Headers();
				for (let index = 0; index < incoming.rawHeaders.length; index += 2)
					headers.append(
						incoming.rawHeaders[index]!,
						incoming.rawHeaders[index + 1]!,
					);
				const status = incoming.statusCode || 500;
				if (status < 200 || status > 599) {
					incoming.destroy();
					reject(
						publicError(
							"AllAuth device login returned an invalid HTTP status.",
						),
					);
					return;
				}
				if (status !== 200 && status !== 400) {
					incoming.destroy();
					resolve(new Response(null, { status, headers }));
					return;
				}
				// Expose headers before consuming the bounded JSON body. One-time device
				// redemption may already have issued a challenge when the connection drops.
				resolve(new Response(Readable.toWeb(incoming) as ReadableStream<Uint8Array>, { status, headers }));
			},
		);
		request.on("error", reject);
		request.end(init?.body);
	});
};

async function deviceRequest(
	path: "/api/auth/device/code" | "/api/auth/device/token",
	body: unknown,
	baseURL: string,
	options: DeviceLoginOptions,
	timeoutMs: number,
): Promise<{ status: number; body: unknown; headers: Headers; interruptedChallenge?: true }> {
	cancelled(options.signal);
	const controller = new AbortController();
	const abort = () => controller.abort();
	options.signal?.addEventListener("abort", abort, { once: true });
	const timeout = setTimeout(abort, timeoutMs);
	try {
		// Device redemption is a server-to-server request. Browser-origin headers and existing credentials are deliberately absent.
		const response = await (options.fetch || deviceFetch)(
			new URL(path, baseURL),
			{
				method: "POST",
				headers: {
					Accept: "application/json",
					"Content-Type": "application/json",
				},
				body: JSON.stringify(body),
				redirect: "error",
				signal: controller.signal,
			},
		);
		if (response.status !== 200 && response.status !== 400) {
			await response.body?.cancel().catch(() => undefined);
			throw requestError(
				response.status === 429
					? "AllAuth device login is rate limited. Wait before retrying."
					: `AllAuth device login returned HTTP ${response.status}. Check that this service supports first-party MCP device login.`,
				{ retryable: response.status === 429 || response.status >= 500, retryAfterMs: retryAfterMs(response.headers) },
			);
		}
		if (
			!response.headers
				.get("content-type")
				?.toLowerCase()
				.includes("application/json")
		) {
			await response.body?.cancel().catch(() => undefined);
			throw publicError(
				"AllAuth device login returned an unexpected response format.",
			);
		}
		const maxBytes = 16384;
		if (Number(response.headers.get("content-length")) > maxBytes) {
			await response.body?.cancel().catch(() => undefined);
			throw publicError(
				"AllAuth device login returned an oversized protocol response.",
			);
		}
		const reader = response.body?.getReader();
		if (!reader)
			throw publicError(
				"AllAuth device login returned an empty protocol response.",
			);
		let content = "";
		let bytes = 0;
		const decoder = new TextDecoder();
		try {
			while (true) {
				let chunk: ReadableStreamReadResult<Uint8Array>;
				try {
					chunk = await reader.read();
				} catch (error) {
					cancelled(options.signal);
					if (path === "/api/auth/device/token" && response.status === 200) {
						const jar = new Map<string, string>();
						updateCookieJar(jar, response.headers);
						if (!hasSessionCookie(jar) && [...jar.keys()].filter((name) => name.endsWith(".two_factor")).length === 1)
							return { status: 200, body: null, headers: response.headers, interruptedChallenge: true };
					}
					throw error;
				}
				if (chunk.done) break;
				bytes += chunk.value.byteLength;
				if (bytes > maxBytes) {
					await reader.cancel();
					throw publicError(
						"AllAuth device login returned an oversized protocol response.",
					);
				}
				content += decoder.decode(chunk.value, { stream: true });
			}
			content += decoder.decode();
		} finally {
			reader.releaseLock();
		}
		let result: unknown;
		try {
			result = JSON.parse(content) as unknown;
		} catch {
			throw publicError("AllAuth device login returned invalid JSON.");
		}
		return { status: response.status, body: result, headers: response.headers };
	} catch (error) {
		cancelled(options.signal);
		if (controller.signal.aborted)
			throw requestError(
				"AllAuth device login timed out.",
				{ retryable: true },
			);
		if (publicErrorMessage(error)) throw error;
		throw requestError(
			"AllAuth device login could not reach the service. Check the configured origin and network; redirects are not followed.",
			{ retryable: true },
		);
	} finally {
		clearTimeout(timeout);
		options.signal?.removeEventListener("abort", abort);
	}
}

async function wait(
	milliseconds: number,
	options: DeviceLoginOptions,
): Promise<void> {
	cancelled(options.signal);
	await new Promise<void>((resolve, reject) => {
		let timer: ReturnType<typeof setTimeout> | undefined;
		const cleanup = () => {
			if (timer) clearTimeout(timer);
			options.signal?.removeEventListener("abort", abort);
		};
		const abort = () => {
			cleanup();
			reject(
				publicError(
					"AllAuth device login was cancelled. No credentials were saved.",
				),
			);
		};
		options.signal?.addEventListener("abort", abort, { once: true });
		const done = () => {
			cleanup();
			resolve();
		};
		if (options.sleep)
			options.sleep(milliseconds).then(done, () => {
				cleanup();
				reject(
					publicError(
						"AllAuth device login could not continue waiting for approval.",
					),
				);
			});
		else timer = setTimeout(done, milliseconds);
	});
	cancelled(options.signal);
}

/** Approve this first-party CLI with Google or another root login, then save only the server-issued management cookie. */
export async function loginDevice(
	options: DeviceLoginOptions = {},
): Promise<void> {
	const baseURL = normalizeBaseURL(options.baseURL);
	const credentialsFile = credentialFilePath(options.credentialsFile);
	const now = options.now || Date.now;
	const notify =
		options.notify ||
		((message: string) => {
			process.stderr.write(`${message}\n`);
		});
	const timeoutMs = options.timeoutMs ?? 30000;
	if (!Number.isFinite(timeoutMs) || timeoutMs < 1)
		throw publicError("The AllAuth device login timeout must be positive.");
	async function finishLogin(cookie: string) {
		cancelled(options.signal);
		notify("Verifying workspace access before saving the session.");
		const client = await createClient({ baseURL, cookie, fetch: options.fetch, timeoutMs });
		for (let attempt = 0; ; attempt++) {
			try {
				await client.request({ method: "GET", path: "/api/workspaces" });
				break;
			} catch (error) {
				const failure = requestFailure(error);
				const delay = Math.max(500 * 2 ** attempt, failure?.retryAfterMs ?? 0);
				if (!failure?.retryable || attempt >= 2 || delay > 5000) throw error;
				await wait(delay, options);
			}
		}
		cancelled(options.signal);
		await saveCredentials(baseURL, cookie, credentialsFile);
	}

	cancelled(options.signal);
	if (options.restart) await clearPendingDeviceMfa(baseURL, credentialsFile);
	const previous = await loadPendingDeviceMfa(baseURL, credentialsFile, now());
	if (previous) {
		notify("Device approval is already complete. Complete MFA in this terminal.");
		await finishLogin(await completeMFA(previous, baseURL, options, timeoutMs, notify));
		return;
	}
	const response = await deviceRequest(
		"/api/auth/device/code",
		{ client_id: "allauth-mcp" },
		baseURL,
		options,
		timeoutMs,
	);
	const parsed = codeResponse.safeParse(response.body);
	if (response.status !== 200 || !parsed.success)
		throw publicError(
			"AllAuth device login returned invalid approval details. Check that the service supports first-party MCP device login.",
		);
	const code = parsed.data;
	verificationURL(
		code.verification_uri,
		baseURL,
		code.user_code,
		code.device_code,
	);
	const approvalURL = verificationURL(
		code.verification_uri_complete || code.verification_uri,
		baseURL,
		code.user_code,
		code.device_code,
	);
	const deadline = now() + code.expires_in * 1000;
	notify(
		`Approve AllAuth MCP using your AllAuth account:\n${approvalURL}\nUser code: ${code.user_code}\nKeep this terminal open. Return here after approval to finish signing in.`,
	);
	let interval = code.interval * 1000;
	let nextDelay = interval;
	let temporaryFailures = 0;
	const maxPolls = Math.ceil(code.expires_in / code.interval);
	for (let attempt = 0; attempt < maxPolls; attempt++) {
		let remainingDelay = nextDelay;
		while (remainingDelay > 0) {
			const remaining = deadline - now();
			if (remaining <= 0)
				throw publicError(
					"AllAuth device approval expired. Start a new login.",
				);
			const delay = Math.min(remainingDelay, remaining, 60000);
			await wait(delay, options);
			remainingDelay -= delay;
		}
		const remaining = deadline - now();
		if (remaining <= 0)
			throw publicError("AllAuth device approval expired. Start a new login.");
		let poll: Awaited<ReturnType<typeof deviceRequest>>;
		try {
			poll = await deviceRequest(
				"/api/auth/device/token",
				{
					grant_type: "urn:ietf:params:oauth:grant-type:device_code",
					device_code: code.device_code,
					client_id: "allauth-mcp",
				},
				baseURL,
				options,
				Math.min(timeoutMs, remaining),
			);
		} catch (error) {
			const failure = requestFailure(error);
			if (!failure?.retryable) throw error;
			if (++temporaryFailures > 4)
				throw publicError("AllAuth reached the polling retry limit after repeated temporary failures. Start a new device login when the service is reachable.");
			nextDelay = Math.max(interval, Math.min(60_000, nextDelay * 2), failure.retryAfterMs ?? 0);
			continue;
		}
		const previousPollFailed = temporaryFailures > 0;
		temporaryFailures = 0;
		nextDelay = Math.max(interval, retryAfterMs(poll.headers) ?? 0);
		if (poll.status === 400) {
			const failure = tokenError.safeParse(poll.body);
			if (!failure.success)
				throw publicError(
					"AllAuth returned an invalid device approval status. Start a new login.",
				);
			if (failure.data.error === "authorization_pending") continue;
			if (failure.data.error === "slow_down") {
				interval += 5000;
				nextDelay = Math.max(nextDelay, interval);
				continue;
			}
			if (failure.data.error === "invalid_grant" && previousPollFailed)
				throw publicError("The previous token response was lost and this one-time grant is no longer available. Start a new device login.");
			if (failure.data.error === "access_denied")
				throw publicError(
					"AllAuth device approval was denied. No credentials were saved.",
				);
			if (failure.data.error === "expired_token")
				throw publicError(
					"AllAuth device approval expired. Start a new login.",
				);
			throw publicError(
				"AllAuth device approval is invalid. Start a new login.",
			);
		}
		const needsMFA = poll.interruptedChallenge || mfaResponse.safeParse(poll.body).success;
		if (!needsMFA && !tokenResponse.safeParse(poll.body).success)
			throw publicError(
				"AllAuth returned invalid device credentials. No credentials were saved.",
			);
		const jar = new Map<string, string>();
		updateCookieJar(jar, poll.headers);
		if (needsMFA) {
			if (hasSessionCookie(jar)) throw publicError("AllAuth returned an active session before its required MFA challenge was complete.");
			const challenge = [...jar].filter(([name]) => name.endsWith(".two_factor"));
			if (challenge.length !== 1) throw publicError("AllAuth did not issue the required MFA challenge cookie.");
			const [name, value] = challenge[0]!;
			const pending = await savePendingDeviceMfa(baseURL, credentialsFile, `${name}=${value}`, now() + deviceMfaLifetimeMs);
			notify("Device approved in your browser. Complete MFA in this terminal.");
			await finishLogin(await completeMFA(pending, baseURL, options, timeoutMs, notify));
			return;
		}
		if (!hasSessionCookie(jar))
			throw publicError(
				"AllAuth did not issue a signed management session cookie. Upgrade the service's first-party MCP device login support, then log in again.",
			);
		// Raw native access_token is intentionally ignored: management requires an authoritative signed root cookie.
		await finishLogin(validateCookie(cookieHeader(jar)));
		return;
	}
	throw publicError("AllAuth device approval expired. Start a new login.");
}
