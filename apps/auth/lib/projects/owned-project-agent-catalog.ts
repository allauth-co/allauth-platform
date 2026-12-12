import type { PoolClient } from "pg";
import * as z from "zod";
import { taskCatalog } from "./agent-task-scopes";
import { agentHostJSON as json } from "./owned-project-agent-enrollment";
import {
	agentMachineAudience,
	authorizeOwnedAgentHostRead,
	decodeAgentMachineJWT,
	agentMachineProblem as problem,
} from "./owned-project-agent-machine";
import {
	authorizeOwnedActiveAgent,
	refreshOwnedAgentHeartbeat,
} from "./owned-project-agent-status";

const listQuery = z.object({
	query: z.string().optional(),
	cursor: z.string().optional(),
	limit: z.coerce.number().optional(),
});
const describeQuery = z.object({ name: z.string() });

function queryValue(url: URL, name: string) {
	const values = url.searchParams.getAll(name);
	return values.length > 1 ? values : values[0];
}

function authenticationRequired(origin: string) {
	return problem(
		401,
		"authentication_required",
		"This server requires authentication to list capabilities. Connect an agent first, then retry with the agent JWT.",
		origin,
	);
}

/** Expose the explicit task catalog while keeping the default grant catalog empty. */
export async function readOwnedAgentCatalog(
	client: PoolClient,
	request: Request,
	path: "/capability/list" | "/capability/describe",
) {
	const url = new URL(request.url);
	const input =
		path === "/capability/describe"
			? describeQuery.safeParse({ name: queryValue(url, "name") })
			: listQuery.safeParse({
					query: queryValue(url, "query"),
					cursor: queryValue(url, "cursor"),
					limit: queryValue(url, "limit"),
				});
	if (!input.success)
		return json(
			{
				code: "VALIDATION_ERROR",
				message: "Validation error",
				originalMessage: input.error.issues
					.map(({ path, message }) => `[query.${path.join(".")}] ${message}`)
					.join("; "),
			},
			400,
		);
	const decoded = decodeAgentMachineJWT(request);
	if (!decoded) return authenticationRequired(url.origin);
	const audience = agentMachineAudience(url, path);
	if (decoded.typ === "host+jwt") {
		const host = await authorizeOwnedAgentHostRead(
			client,
			decoded,
			audience,
			url.origin,
		);
		if (host instanceof Response) return authenticationRequired(url.origin);
	} else {
		const principal = await authorizeOwnedActiveAgent(
			client,
			request,
			url,
			audience,
			decoded,
		);
		if (principal instanceof Response)
			return authenticationRequired(url.origin);
		const refreshed = await refreshOwnedAgentHeartbeat(
			client,
			principal.agent,
			url.origin,
		);
		if (refreshed instanceof Response)
			return authenticationRequired(url.origin);
	}
	if ("name" in input.data) {
		const name = input.data.name;
		const entry = taskCatalog.find((item) => item.name === name);
		if (entry) return json(entry);
	} else if (queryValue(url, "catalog") === "tasks") {
		const { query = "", cursor = "0", limit = taskCatalog.length } = input.data;
		if (
			!/^[0-9]$/.test(cursor) ||
			!Number.isInteger(limit) ||
			limit < 1 ||
			limit > 100
		)
			return problem(400, "invalid_query", "Invalid task catalog page.");
		const matches = taskCatalog.filter((item) => item.name.includes(query));
		const end = Number(cursor) + limit;
		return json({
			capabilities: matches.slice(Number(cursor), end),
			has_more: end < matches.length,
			...(end < matches.length ? { next_cursor: String(end) } : {}),
		});
	}
	return "name" in input.data
		? problem(
				404,
				"capability_not_found",
				`Capability "${input.data.name}" does not exist.`,
			)
		: json({ capabilities: [], has_more: false });
}
