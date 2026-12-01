const codes = {
	FOUND: 302,
	BAD_REQUEST: 400,
	UNAUTHORIZED: 401,
	FORBIDDEN: 403,
	NOT_FOUND: 404,
	METHOD_NOT_ALLOWED: 405,
	CONFLICT: 409,
	PAYLOAD_TOO_LARGE: 413,
	UNSUPPORTED_MEDIA_TYPE: 415,
	UNPROCESSABLE_ENTITY: 422,
	TOO_MANY_REQUESTS: 429,
	INTERNAL_SERVER_ERROR: 500,
	BAD_GATEWAY: 502,
	SERVICE_UNAVAILABLE: 503,
} as const;
const publicError = Symbol("allauth.httpError");
type ErrorBody = { message?: string; code?: string };

/** Create an intentionally public failure for the AllAuth HTTP boundary. */
export function httpError(
	status: keyof typeof codes | number,
	body?: ErrorBody,
	headers: HeadersInit = {},
) {
	return Object.assign(new Error(body?.message), {
		[publicError]: true as const,
		name: "APIError",
		status,
		statusCode: typeof status === "number" ? status : codes[status],
		body,
		headers,
	});
}

export type HttpError = ReturnType<typeof httpError>;

/** Only errors created by the service may expose their message to HTTP clients. */
export function isHttpError(value: unknown): value is HttpError {
	return value instanceof Error && publicError in value;
}
