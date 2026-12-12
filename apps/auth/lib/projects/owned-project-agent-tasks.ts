import { createHash, randomUUID } from "node:crypto";
import type { JWTPayload } from "jose";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { TaskScope } from "./agent-task-scopes";
import { isTaskScope } from "./agent-task-scopes";
import { agentHostJSON as json } from "./owned-project-agent-enrollment";
import { agentMachineProblem as problem } from "./owned-project-agent-machine";

const taskId = z.uuid();
const scope = z.custom<TaskScope>(isTaskScope);
const requested = z
	.array(scope)
	.min(1)
	.max(3)
	.refine((values) => new Set(values).size === values.length);
const requestInput = z.object({
	capabilities: requested,
	reason: z
		.string()
		.trim()
		.min(1)
		.max(240)
		.regex(/^[^\p{Cc}\p{Cf}]+$/u),
});
const decision = z.strictObject({
	task_id: taskId,
	action: z.enum(["approve", "deny"]),
	capabilities: requested,
});
const target = z.strictObject({ task_id: taskId });
const revocation = target.transform((input) => ({
	...input,
	action: "revoke" as const,
}));
const execute = z.strictObject({ capability: scope, arguments: target });
const liveOwner = `u."emailVerified" IS TRUE AND u.banned IS NOT TRUE AND u."directoryDisabled" IS NOT TRUE AND u."isAnonymous" IS NOT TRUE`;
const liveAgent = `a.mode='delegated' AND a.status='active' AND h.status='active' AND a."userId"=h."userId"
 AND a."expiresAt">statement_timestamp() AND h."expiresAt">statement_timestamp()`;
const liveSession = `s."userId"=t."userId" AND s."impersonatedBy" IS NULL AND s."expiresAt">statement_timestamp()`;
const effectiveStatus = `CASE
 WHEN t.status NOT IN ('pending','approved') THEN t.status
 WHEN t."expiresAt"<=statement_timestamp() THEN 'expired'
 WHEN t.status='approved' AND NOT EXISTS (SELECT 1 FROM "session" s WHERE s.id=t."sessionId" AND ${liveSession}) THEN 'revoked'
 ELSE t.status END`;

const forbidden = () =>
	problem(
		403,
		"task_not_authorized",
		"This task does not authorize the requested action.",
	);
const missing = () => problem(404, "task_not_found", "Task not found.");
const unavailable = () =>
	problem(
		409,
		"task_unavailable",
		"This task has expired or was already resolved.",
	);

/** A delegated task always binds the signed proof to this realm, action and exact JSON body. */
export function taskProofMatches(
	request: Request,
	route: string,
	body: unknown,
	claims: JWTPayload,
	hostId: string,
) {
	const url = new URL(request.url);
	const serialized = JSON.stringify(body);
	return (
		request.method === "POST" &&
		!url.search &&
		claims.iss === hostId &&
		claims.aud === url.origin + url.pathname.slice(0, -route.length) &&
		claims.htm === "POST" &&
		claims.htu === url.origin + url.pathname &&
		typeof claims.exp === "number" &&
		typeof claims.iat === "number" &&
		claims.exp > claims.iat &&
		claims.exp <= claims.iat + 60 &&
		typeof serialized === "string" &&
		claims.ath === createHash("sha256").update(serialized).digest("base64url")
	);
}

/** Unrecognized or constrained grants never broaden into a supported task. */
export function taskRequest(body: unknown) {
	const parsed = requestInput.safeParse(body);
	return parsed.success ? parsed.data : null;
}

/** Require the same eligible user for registration, review and execution. */
export async function eligibleTaskOwner(
	client: PoolClient,
	userId: string,
	hostId: string,
) {
	const owner = await client.query(
		`SELECT 1 FROM "user" u JOIN "agentHost" h ON h."userId"=u.id WHERE u.id=$1 AND h.id=$2
	 AND h."expiresAt">statement_timestamp() AND ${liveOwner}`,
		[userId, hostId],
	);
	return owner.rowCount === 1;
}

/** Create a single pending task for an already locked agent. No data is disclosed at this step. */
export async function createAgentTask(
	client: PoolClient,
	agentId: string,
	userId: string,
	input: z.infer<typeof requestInput>,
) {
	await client.query(
		`UPDATE "allauthAgentTask" t SET status=${effectiveStatus},"updatedAt"=statement_timestamp()
	 WHERE "agentId"=$1 AND status IN ('pending','approved') AND status IS DISTINCT FROM (${effectiveStatus})`,
		[agentId],
	);
	const {
		rows: [task],
	} = await client.query<{ task_id: string; status: string; expires_at: Date }>(
		`INSERT INTO "allauthAgentTask"(id,"agentId","hostId","userId","agentName","hostName",reason,capabilities,"expiresAt")
		SELECT $1,a.id,h.id,a."userId",a.name,COALESCE(h.name,'Registered host'),$4,$5,
		 LEAST(statement_timestamp()+interval '5 minutes',a."expiresAt",h."expiresAt")
		FROM "agent" a JOIN "agentHost" h ON h.id=a."hostId" JOIN "user" u ON u.id=a."userId"
		WHERE a.id=$2 AND a."userId"=$3 AND ${liveAgent} AND ${liveOwner}
		ON CONFLICT DO NOTHING RETURNING id AS task_id,status,"expiresAt" AS expires_at`,
		[randomUUID(), agentId, userId, input.reason, input.capabilities],
	);
	return task;
}

/** Return only this owner's task details and recent aggregate usage. */
export async function reviewAgentTasks(client: PoolClient, userId: string) {
	const { rows: tasks } = await client.query<{
		status: string;
		executed: TaskScope[];
	}>(
		`SELECT t.id AS task_id,t."agentId" AS agent_id,t."agentName" AS agent_name,t."hostName" AS host_name,
		t.capabilities,t.reason,t.executed,${effectiveStatus} AS status,t."createdAt" AS created_at,t."expiresAt" AS expires_at
		FROM "allauthAgentTask" t WHERE t."userId"=$1 ORDER BY t."createdAt" DESC LIMIT 50`,
		[userId],
	);
	const analytics = {
		executions: tasks.reduce((sum, t) => sum + t.executed.length, 0),
		pending: tasks.filter((t) => t.status === "pending").length,
		completed: tasks.filter((t) => t.status === "completed").length,
		denied: tasks.filter((t) => t.status === "denied").length,
		revoked: tasks.filter((t) => t.status === "revoked").length,
		expired: tasks.filter((t) => t.status === "expired").length,
	};
	return json({ tasks, analytics });
}

/** Lock the same agent as its signed executor before approving, denying or revoking consent. */
export async function decideAgentTask(
	client: PoolClient,
	userId: string,
	sessionId: string,
	body: unknown,
	revoke: boolean,
) {
	const parsed = revoke ? revocation.safeParse(body) : decision.safeParse(body);
	if (!parsed.success)
		return problem(
			400,
			"invalid_task",
			"Choose a task and confirm its exact scopes.",
		);
	const input = parsed.data;
	const {
		rows: [targetAgent],
	} = await client.query<{ agentId: string; hostId: string }>(
		'SELECT "agentId","hostId" FROM "allauthAgentTask" WHERE id=$1 AND "userId"=$2',
		[input.task_id, userId],
	);
	if (!targetAgent) return missing();
	const { agentId, hostId } = targetAgent;
	await client.query('SELECT id FROM "agentHost" WHERE id=$1 FOR SHARE', [
		hostId,
	]);
	await client.query('SELECT id FROM "agent" WHERE id=$1 FOR UPDATE', [
		agentId,
	]);
	if (input.action === "revoke") {
		const changed = await client.query(
			`UPDATE "allauthAgentTask" SET status='revoked',"updatedAt"=statement_timestamp()
		 WHERE id=$1 AND "userId"=$2 AND status IN ('pending','approved')`,
			[input.task_id, userId],
		);
		return changed.rowCount ? json({ status: "revoked" }) : unavailable();
	}
	const {
		rows: [task],
	} = await client.query<{ capabilities: TaskScope[] }>(
		`SELECT capabilities FROM "allauthAgentTask" WHERE id=$1 AND "userId"=$2 AND status='pending'
		 AND "expiresAt">statement_timestamp() FOR UPDATE`,
		[input.task_id, userId],
	);
	if (!task) return unavailable();
	if (
		task.capabilities.length !== input.capabilities.length ||
		!task.capabilities.every((value) => input.capabilities.includes(value))
	) {
		return problem(
			400,
			"scope_mismatch",
			"Review every requested scope before continuing.",
		);
	}
	const status = input.action === "approve" ? "approved" : "denied";
	const changed = await client.query(
		`UPDATE "allauthAgentTask" t SET status=$4,"updatedAt"=statement_timestamp(),
	 "sessionId"=CASE WHEN $4='approved' THEN s.id ELSE NULL END,
	 "expiresAt"=LEAST(statement_timestamp()+interval '5 minutes',a."expiresAt",h."expiresAt",s."expiresAt")
	 FROM "session" s,"agent" a,"agentHost" h,"user" u
	 WHERE t.id=$1 AND t."userId"=$2 AND t.status='pending' AND t."expiresAt">statement_timestamp()
	 AND s.id=$3 AND ${liveSession} AND u.id=t."userId" AND ${liveOwner}
	 AND a.id=t."agentId" AND h.id=t."hostId" AND a."hostId"=h.id AND a."userId"=u.id AND ${liveAgent}`,
		[input.task_id, userId, sessionId, status],
	);
	return changed.rowCount ? json({ status }) : unavailable();
}

/** Poll a task without revealing the browser identity, purpose or session identifiers. */
export async function readAgentTask(
	client: PoolClient,
	agentId: string,
	userId: string,
	body: unknown,
) {
	const input = target.safeParse(body);
	if (!input.success) return problem(400, "invalid_task", "Choose a task.");
	const {
		rows: [task],
	} = await client.query<{ status: string }>(
		`SELECT id AS task_id,${effectiveStatus} AS status,capabilities,executed,"expiresAt" AS expires_at
		FROM "allauthAgentTask" t WHERE id=$1 AND "agentId"=$2 AND "userId"=$3`,
		[input.data.task_id, agentId, userId],
	);
	return task ? json(task) : missing();
}

/** Atomically consume a single approved read on the same transaction as the projection. */
export async function executeAgentTask(
	client: PoolClient,
	agentId: string,
	userId: string,
	body: unknown,
) {
	const parsed = execute.safeParse(body);
	if (!parsed.success)
		return problem(
			400,
			"invalid_task",
			"Provide a supported capability and its task ID.",
		);
	const {
		capability,
		arguments: { task_id },
	} = parsed.data;
	const consumed = await client.query(
		`UPDATE "allauthAgentTask" t SET executed=array_append(t.executed,$4::text),
		 status=CASE WHEN cardinality(t.executed)+1=cardinality(t.capabilities) THEN 'completed' ELSE 'approved' END,
		 "updatedAt"=statement_timestamp()
		FROM "session" s,"agent" a,"agentHost" h,"user" u
		WHERE t.id=$1 AND t."agentId"=$2 AND t."userId"=$3 AND t.status='approved'
		 AND t."expiresAt">statement_timestamp() AND $4=ANY(t.capabilities) AND NOT ($4=ANY(t.executed))
		 AND s.id=t."sessionId" AND ${liveSession} AND u.id=t."userId" AND ${liveOwner}
		 AND a.id=t."agentId" AND h.id=t."hostId" AND a."hostId"=h.id AND a."userId"=u.id AND ${liveAgent}`,
		[task_id, agentId, userId, capability],
	);
	if (!consumed.rowCount) return forbidden();
	switch (capability) {
		case "allauth.profile.read": {
			const {
				rows: [profile],
			} = await client.query<{ id: string; name: string }>(
				'SELECT id,name FROM "user" WHERE id=$1',
				[userId],
			);
			return json({ result: profile });
		}
		case "allauth.organizations.read": {
			const { rows: organizations } = await client.query(
				`SELECT o.id,o.name,o.slug,m.role FROM "organization" o JOIN "member" m ON m."organizationId"=o.id
				 WHERE m."userId"=$1 ORDER BY o.id LIMIT 100`,
				[userId],
			);
			return json({ result: { organizations } });
		}
		case "allauth.sessions.summary": {
			const {
				rows: [summary],
			} = await client.query<{ active: number }>(
				`SELECT COUNT(*)::int AS active FROM "session"
			 WHERE "userId"=$1 AND "expiresAt">statement_timestamp() AND "impersonatedBy" IS NULL`,
				[userId],
			);
			return json({ result: summary });
		}
	}
}
