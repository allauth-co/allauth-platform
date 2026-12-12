import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { lockProjectSettings } from "../auth-policy/serialization";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import { lockOwnedProjectWorkspaceAdministrator } from "../projects/owned-project-admin-authority";
import { getProject, projectRegistryPool } from "../projects/registry";
import { checkedProjectSchema } from "../projects/validation";
import {
	requireWorkspaceActor,
	requireWorkspacePrincipal,
} from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import { createTemplateKey, publicJwk } from "./keys";
import { templateProject } from "./project";
import type { TemplateSettings } from "./settings";
import { templateChange, templateList } from "./settings";

/** Browser-only project settings. No private keys or actual user attributes enter this response. */
export function templateAdministration(request: Request, slug: string) {
	return apiResponse(async () => {
		if (request.headers.has("authorization") || new URL(request.url).search)
			throw httpError("FORBIDDEN");
		const env = await getAuthEnvironment();
		if (request.method === "PATCH") requireSameOrigin(request, env);
		else if (request.method !== "GET") throw httpError("METHOD_NOT_ALLOWED");
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = await getProject(slug, env);
		const change =
			request.method === "PATCH"
				? templateChange.parse(await consoleBody(request, 16384))
				: null;
		return workspaceTransaction(env, async (client) => {
			if (change) await lockProjectSettings(client, project.id);
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(
					client,
					project,
					principal,
				))
			)
				throw httpError("FORBIDDEN");
			const { role } = await requireWorkspaceActor(
				principal,
				project.workspaceId,
				env,
				{ database: client },
			);
			const canManage = role === "owner" || role === "platform-admin";
			const scope = await templateProject(client, project, env);
			if (!scope) throw httpError("NOT_FOUND");
			const { table, issuer, jwksUrl, audiences, environment } = scope;
			const read = async (): Promise<TemplateSettings> => {
				const row = (
					await client.query<{
						templates: unknown;
						version: number;
						publicKey: unknown;
						previousUntil: Date | null;
					}>(
						`SELECT version,templates,"publicKey",CASE WHEN "previousUntil">clock_timestamp() THEN "previousUntil" END AS "previousUntil"
					 FROM ${table} WHERE "projectId"=$1`,
						[project.id],
					)
				).rows[0];
				return {
					issuer,
					jwksUrl,
					environment,
					audiences,
					canManage,
					version: row?.version ?? 0,
					templates: row ? templateList.parse(row.templates) : [],
					kid: row ? publicJwk.parse(row.publicKey).kid : null,
					previousUntil: row?.previousUntil?.toISOString() ?? null,
				};
			};
			const current = await read();
			if (!change) return json(current);
			if (!canManage) throw httpError("FORBIDDEN");
			if (environment === "production" && !change.confirmProduction)
				throw httpError("BAD_REQUEST", {
					message: "Confirm the production change.",
				});
			if (change.version !== current.version)
				throw httpError("CONFLICT", {
					message: "Settings changed. Reload before saving.",
				});
			if (change.templates.some((item) => !audiences.includes(item.audience)))
				throw httpError("BAD_REQUEST", {
					message: "Choose a registered HTTPS audience for each template.",
				});
			if (change.rotate && (!current.kid || current.previousUntil))
				throw httpError("CONFLICT", {
					message:
						"Rotation needs an existing key with no overlap in progress.",
				});
			const values = [project.id, JSON.stringify(change.templates)];
			if (!current.kid || change.rotate) {
				if (!current.kid && !change.templates.length)
					throw httpError("BAD_REQUEST");
				const { publicKey, privateKey } = await createTemplateKey(
					env,
					project.id,
				);
				values.push(JSON.stringify(publicKey), privateKey);
				if (!current.kid)
					await client.query(
						`INSERT INTO ${table} ("projectId",templates,"publicKey","privateKey") VALUES ($1,$2,$3,$4)`,
						values,
					);
				else
					await client.query(
						`UPDATE ${table} SET templates=$2, "previousKey"="publicKey",
					 "previousUntil"=clock_timestamp()+interval '6 minutes',"publicKey"=$3,"privateKey"=$4,
					 version=version+1,"updatedAt"=now() WHERE "projectId"=$1`,
						values,
					);
			} else {
				await client.query(
					`UPDATE ${table} SET templates=$2,version=version+1,"updatedAt"=now() WHERE "projectId"=$1`,
					values,
				);
			}
			await workspaceAudit(
				client,
				principal.user.id,
				change.rotate ? "jwt_templates.rotated" : "jwt_templates.updated",
				project.id,
				project.workspaceId,
			);
			return json(await read());
		});
	});
}

/** Read-only key discovery for exactly one issuer, including unexpired rotation overlap. */
export function templateVerificationKeys(slug: string, projectId: string) {
	return apiResponse(async () => {
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		if (project.id !== projectId) throw httpError("NOT_FOUND");
		const schema = checkedProjectSchema(project.schemaName);
		const row = (
			await projectRegistryPool(env).query<{
				publicKey: unknown;
				previous: unknown;
			}>(
				`SELECT "publicKey", CASE WHEN "previousUntil">clock_timestamp() THEN "previousKey" END AS previous
			 FROM "${schema}"."allauthJwtTemplateSettings" WHERE "projectId"=$1`,
				[projectId],
			)
		).rows[0];
		return json({
			keys: row
				? [
						publicJwk.parse(row.publicKey),
						...(row.previous ? [publicJwk.parse(row.previous)] : []),
					]
				: [],
		});
	});
}
