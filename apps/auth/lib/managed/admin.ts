import * as z from "zod";
import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { setting } from "../configuration";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import {
	credentialSchema,
	platformCredentialRealm,
} from "../projects/credential-realm";
import { lockOwnedProjectWorkspaceAdministrator } from "../projects/owned-project-admin-authority";
import { getProject } from "../projects/registry";
import { requireWorkspacePrincipal } from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import { providerReadiness } from "./providers";
import {
	budgetUpdate,
	platformServiceScope,
	readBudget,
	readServicePolicy,
	saveServiceSetting,
	serviceUsage,
	settingUpdate,
} from "./storage";
import { travelConfigured } from "./travel";

const update = z.discriminatedUnion("target", [
	settingUpdate.extend({ target: z.literal("environment") }),
	budgetUpdate.extend({ target: z.literal("budget") }),
]);

/** Keep deployment-wide budgets distinct from each environment's feature selection. */
export function serviceAdministration(request: Request, slug?: string) {
	return apiResponse(async () => {
		if (new URL(request.url).search) throw httpError("BAD_REQUEST");
		const env = await getAuthEnvironment();
		const writing = request.method === "PATCH";
		if (writing) requireSameOrigin(request, env);
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = slug !== undefined ? await getProject(slug, env) : null;
		const { realmId, workspaceId } = project
			? { realmId: project.id, workspaceId: project.workspaceId }
			: platformServiceScope;
		const change = writing ? update.parse(await consoleBody(request)) : null;
		const selfHosted =
			setting(env, "ALLAUTH_DEPLOYMENT_MODE") === "self-hosted";
		if (change?.target === "budget" && (project || selfHosted))
			throw httpError("FORBIDDEN");
		const { sms, challenge } = providerReadiness(env);
		const ready = { sms, challenge, travel: await travelConfigured(env) };
		return workspaceTransaction(env, async (db) => {
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(
					db,
					project ?? platformCredentialRealm,
					principal,
				))
			)
				throw httpError("FORBIDDEN");
			if (change) {
				const { target, ...value } = change;
				let clearTravel = false;
				if (target === "environment") {
					const previous = (await readServicePolicy(db, realmId)).policy;
					clearTravel = previous.travel && !change.policy.travel;
					for (const key of ["sms", "challenge", "travel"] as const)
						if (change.policy[key] && !previous[key] && !ready[key])
							throw httpError("CONFLICT", {
								message:
									"The operator must configure this service before activation.",
							});
				}
				await saveServiceSetting(
					db,
					target === "budget" ? "budget" : realmId,
					value,
				);
				if (clearTravel) {
					const schema = credentialSchema(
						project?.schemaName ?? platformCredentialRealm,
					);
					await db.query(`DELETE FROM "${schema}"."allauthTravel"`);
				}
				await workspaceAudit(
					db,
					principal.user.id,
					"services." + target + ".updated",
					realmId,
					workspaceId,
				);
			}
			return json({
				ready,
				selfHosted,
				environment: await readServicePolicy(db, realmId),
				usage: await serviceUsage(db, env, workspaceId),
				...(!project && !selfHosted ? { budget: await readBudget(db) } : {}),
			});
		});
	});
}
