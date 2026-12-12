import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { authPolicySchema } from "../auth-policy/policy";
import {
	registrationAddressAllowed,
	registrationEmail,
} from "../auth-policy/registration";
import type { AuthEnvironment } from "../configuration";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import { requireWorkspacePrincipal } from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import { lockOwnedProjectWorkspaceAdministrator } from "./owned-project-admin-authority";
import { prepareRegistrationDelivery } from "./registration-delivery";
import type { Project } from "./registry";
import { getProject, projectRegistryPool } from "./registry";
import { checkedProjectSchema } from "./validation";

const change = z.discriminatedUnion("action", [
	z.strictObject({
		action: z.literal("invite"),
		email: registrationEmail,
		sendEmail: z.boolean().optional(),
	}),
	z.strictObject({
		action: z.literal("approve"),
		id: z.uuid(),
		version: z.int().positive(),
		sendEmail: z.boolean().optional(),
	}),
	z.strictObject({
		action: z.enum(["send", "decline", "revoke"]),
		id: z.uuid(),
		version: z.int().positive(),
	}),
]);
const pagination = z.strictObject({
	offset: z.coerce.number().int().min(0).max(100000).default(0),
});

/** Only call after locking the authorized project and its administrator in this transaction. */
export async function reviewRegistration(
	client: PoolClient,
	project: Pick<Project, "id" | "workspaceId" | "schemaName">,
	actor: string,
	input: unknown,
	context?: { request: Request; env: AuthEnvironment },
) {
	const item = change.parse(input);
	const schema = checkedProjectSchema(project.schemaName);
	const config = await client.query<{ policy: unknown }>(
		'SELECT policy FROM public."allauthAuthConfiguration" WHERE id=$1 FOR SHARE',
		[project.id],
	);
	const policy =
		config.rows[0] && authPolicySchema.parse(config.rows[0].policy);
	const registration = policy?.registration;
	const conflict = () =>
		httpError("CONFLICT", {
			message: "Access changed. Refresh the list and try again.",
		});
	const sending =
		item.action === "send" || ("sendEmail" in item && item.sendEmail === true);
	const granting =
		item.action === "invite" || item.action === "approve" || sending;
	if (
		granting &&
		(!policy?.signUpEnabled || !registration || registration.mode === "open")
	)
		throw httpError("CONFLICT", {
			message: "Enable invitations or a waitlist before granting access.",
		});

	const table = `"${schema}"."allauthRegistration"`;
	const existing =
		item.action === "invite"
			? undefined
			: (
					await client.query<{ email: string; status: string }>(
						`SELECT email,status FROM ${table}
			 WHERE id=$1 AND version=$2 AND "expiresAt" > clock_timestamp() FOR UPDATE`,
						[item.id, item.version],
					)
				).rows[0];
	const email = item.action === "invite" ? item.email : existing?.email;
	if (!email) throw conflict();
	if (
		granting &&
		registration &&
		!registrationAddressAllowed(registration, email)
	)
		throw httpError("BAD_REQUEST", {
			message: "The registration rules exclude this address.",
		});
	let target: string;
	if (item.action === "invite") {
		const result = await client.query<{ id: string }>(
			`INSERT INTO ${table} AS r (id,email,status,"actorId","expiresAt")
			 SELECT $1,$2,'invited',$3,now()+interval '7 days'
			 WHERE NOT EXISTS (SELECT 1 FROM "${schema}"."user" WHERE email=$2)
			 ON CONFLICT(email) DO UPDATE SET status='invited',"actorId"=$3,
			 "expiresAt"=EXCLUDED."expiresAt","updatedAt"=now(),version=r.version+1
			 WHERE r.status IN ('revoked','declined','used') OR r."expiresAt" <= now()
			 RETURNING id`,
			[randomUUID(), email, actor],
		);
		if (!result.rows[0])
			throw httpError("CONFLICT", {
				message: "This address already has an account or an active request.",
			});
		target = result.rows[0].id;
	} else if (item.action === "send") {
		target = item.id;
	} else {
		if (
			item.action === "revoke"
				? !["approved", "invited"].includes(existing?.status ?? "")
				: existing?.status !== "waiting" ||
					(item.action === "approve" && registration?.mode !== "waitlist")
		)
			throw conflict();
		target = item.id;
		const status = {
			approve: "approved",
			decline: "declined",
			revoke: "revoked",
		}[item.action];
		await client.query(
			`UPDATE ${table} SET status=$2,"actorId"=$3,version=version+1,"updatedAt"=now(),
			 "expiresAt"=now()+interval '7 days' WHERE id=$1`,
			[target, status, actor],
		);
	}
	let delivery:
		| Awaited<ReturnType<typeof prepareRegistrationDelivery>>
		| undefined;
	if (sending) {
		if (!context || !policy) throw conflict();
		delivery = await prepareRegistrationDelivery(
			client,
			project,
			policy,
			target,
			actor,
			context,
		);
		if (item.action !== "send")
			await workspaceAudit(
				client,
				actor,
				"registration.send",
				target,
				project.workspaceId,
			);
	}
	await workspaceAudit(
		client,
		actor,
		"registration." + item.action,
		target,
		project.workspaceId,
	);
	return delivery;
}

/** Review environment-scoped invitations and waitlist requests using the manager's active session. */
export function registrationAdministration(request: Request, slug: string) {
	return apiResponse(async () => {
		if (request.headers.has("authorization")) throw httpError("FORBIDDEN");
		const env = await getAuthEnvironment();
		const writing = request.method === "POST";
		if (writing) requireSameOrigin(request, env);
		const params = new URL(request.url).searchParams;
		if (params.size > (writing ? 0 : 1)) throw httpError("BAD_REQUEST");
		const { offset } = pagination.parse(Object.fromEntries(params));
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = await getProject(slug, env);
		const input = writing ? await consoleBody(request, 1024) : undefined;
		const result = await workspaceTransaction(env, async (client) => {
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(
					client,
					project,
					principal,
				))
			)
				throw httpError("FORBIDDEN");
			if (writing) {
				const deliver = await reviewRegistration(
					client,
					project,
					principal.user.id,
					input,
					{ request, env },
				);
				return deliver ?? json({ success: true });
			}
			const schema = checkedProjectSchema(project.schemaName);
			const { rows } = await client.query(
				`SELECT id,email,status,version,"createdAt","expiresAt",
				 CASE WHEN "mailRegistrationId"=id AND "mailVersion"=version THEN
				   CASE WHEN "mailStatus" IN ('reserved','sending') AND "mailAttemptedAt"<=now()-interval '10 minutes' THEN 'unknown'
				   WHEN "mailStatus"='reserved' THEN 'sending' ELSE "mailStatus" END
				 END AS "mailStatus",
				 CASE WHEN "mailRegistrationId"=id AND "mailVersion"=version THEN "mailAttemptedAt" END AS "mailAttemptedAt"
				 FROM "${schema}"."allauthRegistration"
				 WHERE status IN ('waiting','approved','invited') AND "expiresAt" > now()
				 ORDER BY (status='waiting') DESC,"updatedAt" DESC,id DESC LIMIT 51 OFFSET $1`,
				[offset],
			);
			return json({ items: rows.slice(0, 50), more: rows.length > 50 });
		});
		if (result instanceof Response) return result;
		try {
			const mailStatus = await result(projectRegistryPool(env));
			if (mailStatus === "failed" || mailStatus === "cancelled")
				return json(
					{
						error:
							"The review was saved, but email delivery was not confirmed. Check the invitation list before retrying.",
						mailStatus,
					},
					502,
				);
			return json({ success: true, mailStatus });
		} catch {
			return json(
				{
					error:
						"The review was saved. Email status is unknown. Refresh the invitation list before retrying.",
				},
				503,
			);
		}
	});
}
