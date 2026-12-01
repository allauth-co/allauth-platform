import * as z from "zod";
import { getAuthEnvironment } from "./auth-environment";
import { commercialLimitError } from "./billing/entitlements";
import type { AuthEnvironment } from "./configuration";
import { authOrigin } from "./configuration";
import { ConsoleRequestError } from "./console/request-error";
import { httpError, isHttpError } from "./http-error";
export function json(value: unknown, status = 200): Response {
	return Response.json(value, {
		status,
		headers: {
			"Cache-Control": "no-store",
			Pragma: "no-cache",
			"X-Content-Type-Options": "nosniff",
		},
	});
}

export function requireSameOrigin(request: Request, env: AuthEnvironment) {
	if (request.headers.get("origin") !== authOrigin(env))
		throw httpError("FORBIDDEN", {
			message: "A same-origin request is required.",
		});
}

export async function apiResponse(
	callback: (selectWorkspace: (workspace: string) => void) => Promise<Response>,
) {
	let upgradeWorkspace: string | undefined;
	try {
		return await callback((workspace) => {
			upgradeWorkspace = workspace;
		});
	} catch (error) {
		const limit = commercialLimitError(error);
		if (limit)
			return json(
				{
					error: limit.body?.message,
					code: limit.body?.code,
					...(upgradeWorkspace
						? {
								upgradeUrl: `/admin/workspaces?${new URLSearchParams({ workspace: upgradeWorkspace, tab: "billing" })}`,
							}
						: {}),
				},
				limit.statusCode,
			);
		if (isHttpError(error) || error instanceof ConsoleRequestError) {
			const message =
				error instanceof ConsoleRequestError
					? error.message
					: error.body?.message;
			return json(
				{ error: message || "The request is not permitted." },
				error.statusCode,
			);
		}
		if (error instanceof z.ZodError)
			return json({ error: "The request contains invalid fields." }, 400);
		if (
			error &&
			typeof error === "object" &&
			"code" in error &&
			error.code === "23505"
		)
			return json(
				{ error: "A record with this identifier already exists." },
				409,
			);
		// Do not log exception bodies: provider errors can include credentials or tokens.
		console.error(
			"AllAuth API request failed",
			error instanceof Error ? error.name : "UnknownError",
		);
		return json({ error: "The request could not be completed." }, 500);
	}
}

/** Run a platform-only management operation without constructing a legacy auth instance. */
export function platformApiRoute(
	request: Request,
	callback: (env: AuthEnvironment) => Promise<Response>,
) {
	return apiResponse(async () => {
		if (new URL(request.url).searchParams.get("project"))
			throw httpError("BAD_REQUEST", {
				message: "This endpoint manages the AllAuth platform.",
			});
		return callback(await getAuthEnvironment());
	});
}
