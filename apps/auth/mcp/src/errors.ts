const publicErrors = new WeakSet<Error>();
interface RequestFailure { retryable: boolean; retryAfterMs?: number; code?: string }
const requestFailures = new WeakMap<Error, RequestFailure>();

/** Mark only application-authored messages that are safe to return to an MCP or CLI user. */
export function publicError(message: string): Error {
	const error = new Error(message);
	publicErrors.add(error);
	return error;
}

/** Untrusted transport, parsing, and service errors have no public message. */
export function publicErrorMessage(error: unknown): string | undefined {
	return error instanceof Error && publicErrors.has(error) ? error.message : undefined;
}

/** Attach safe protocol metadata for retry decisions without exposing service responses. */
export function requestError(message: string, failure: RequestFailure): Error {
	const error = publicError(message);
	requestFailures.set(error, failure);
	return error;
}

export function requestFailure(error: unknown): RequestFailure | undefined {
	return error instanceof Error ? requestFailures.get(error) : undefined;
}

export function retryAfterMs(headers: Headers): number | undefined {
	const value = headers.get("retry-after");
	if (!value) return;
	const milliseconds = /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - Date.now();
	if (Number.isFinite(milliseconds)) return Math.max(0, milliseconds);
}
