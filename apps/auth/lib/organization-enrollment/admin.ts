import type { PoolClient } from "pg";
import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import { lockOwnedProjectWorkspaceAdministrator } from "../projects/owned-project-admin-authority";
import { getProject } from "../projects/registry";
import { checkedProjectSchema } from "../projects/validation";
import { requireWorkspacePrincipal } from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import { checkDomain, domainChallenges } from "./domain";
import { administration } from "./policy";
import { administer } from "./store";

/** Private fields and project-defined grants are restricted to current workspace administrators. */
export function organizationAdministration(request: Request, slug: string) {
	return apiResponse(async () => {
		if (
			new URL(request.url).search ||
			[
				"authorization",
				"x-api-key",
				"allauth-backend-key",
				"allauth-machine-key",
			].some((key) => request.headers.has(key))
		)
			throw httpError("FORBIDDEN");
		const env = await getAuthEnvironment();
		requireSameOrigin(request, env);
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = await getProject(slug, env);
		const input = administration.parse(await consoleBody(request));
		const authorize = async (db: PoolClient) => {
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(db, project, principal))
			)
				throw httpError("FORBIDDEN");
			await db.query(
				`SET LOCAL search_path TO "${checkedProjectSchema(project.schemaName)}", pg_temp`,
			);
		};
		let verified: string | undefined;
		if (input.action === "checkDomain") {
			const record = await workspaceTransaction(env, async (db) => {
				await authorize(db);
				return (await domainChallenges(db, input.organizationId)).find(
					(entry) => entry.id === input.id && !entry.verified,
				);
			});
			if (!record) throw httpError("NOT_FOUND");
			await checkDomain(record);
			verified = record.challenge;
		}
		return workspaceTransaction(env, async (db) => {
			await authorize(db);
			const result = verified
				? await administer(db, input, verified)
				: await administer(db, input);
			if (input.action !== "read")
				await workspaceAudit(
					db,
					principal.user.id,
					"organization.policy." + input.action,
					input.action === "define"
						? project.id
						: input.action === "grant"
							? input.memberId
							: input.organizationId,
					project.workspaceId,
				);
			return json(result);
		});
	});
}
