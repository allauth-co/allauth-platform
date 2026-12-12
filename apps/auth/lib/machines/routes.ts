import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { consoleBody } from "../console/database";
import { httpError } from "../http-error";
import { lockOwnedProjectWorkspaceAdministrator } from "../projects/owned-project-admin-authority";
import { verifiedProjectRequest } from "../projects/proxy";
import { getProject, projectRegistryPool } from "../projects/registry";
import { withResolvedProjectAuthEngine } from "../projects/runtime";
import { consumeProxySessionCheck } from "../projects/session-introspection-admission";
import { requireWorkspacePrincipal } from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import {
	adminInput,
	machineAuthorization,
	machineInput,
	machineLimits,
	organizationInput,
} from "./policy";
import { machineSigning } from "./signing";
import { machineStore } from "./store";

function humanRequest(request: Request) {
	if (
		new URL(request.url).search ||
		[
			"authorization",
			"allauth-machine-key",
			"allauth-backend-key",
			"x-api-key",
		].some((header) => request.headers.has(header))
	)
		throw httpError("FORBIDDEN");
}

/** Manage one immutable project under current, non-impersonated workspace authority. */
export function machineAdministration(request: Request, slug: string) {
	return apiResponse(async () => {
		humanRequest(request);
		const env = await getAuthEnvironment();
		if (request.method !== "GET") requireSameOrigin(request, env);
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = await getProject(slug, env);
		const input =
			request.method === "GET"
				? null
				: adminInput.parse(await consoleBody(request));
		return workspaceTransaction(env, async (db) => {
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(db, project, principal))
			)
				throw httpError("FORBIDDEN");
			const repository = machineStore(
				db,
				project.schemaName,
				machineLimits(env),
				machineSigning(env, project),
			);
			if (!input) return json(await repository.list());
			const result = await repository.administer(input);
			const subject =
				"machine" in result
					? result.machine?.id
					: "id" in input
						? input.id
						: "machineId" in input
							? input.machineId
							: project.id;
			await workspaceAudit(
				db,
				principal.user.id,
				"machine." + input.action,
				subject ?? project.id,
				project.workspaceId,
			);
			return json(result);
		});
	});
}

/** This endpoint is server-only and cannot resolve, set or elevate a browser session. */
export function machineRequest(request: Request, slug: string) {
	return apiResponse(async () => {
		const input = machineInput.parse(await consoleBody(request));
		const credentials = machineAuthorization(request, input);
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		if (
			!(
				await consumeProxySessionCheck(
					projectRegistryPool(env),
					"machine:" + project.id,
				)
			).allowed
		)
			throw httpError("TOO_MANY_REQUESTS");
		return workspaceTransaction(env, async (db) =>
			json(
				await machineStore(
					db,
					project.schemaName,
					machineLimits(env),
					machineSigning(env, project),
				).operate(input, credentials),
			),
		);
	});
}

/** Validate both the app-server signature and the signed-in organization's current local authority. */
export function organizationKeyRequest(request: Request, slug: string) {
	return apiResponse(async () => {
		humanRequest(request);
		if (!request.headers.has("allauth-proxy-signature"))
			throw httpError("FORBIDDEN");
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		const signed = await verifiedProjectRequest(request, project, env, {
			consumeBody: true,
		});
		if (
			signed.headers.get("origin") !==
			request.headers.get("allauth-proxy-origin")
		)
			throw httpError("FORBIDDEN");
		const input = organizationInput.parse(await consoleBody(signed));
		const principal = await withResolvedProjectAuthEngine(
			project,
			({ engine }) => engine.readPrincipal(signed.headers),
			env,
		);
		if (
			!principal ||
			!principal.user.emailVerified ||
			principal.user.banned ||
			principal.session.impersonatedBy
		)
			throw httpError("FORBIDDEN");
		if (
			!(
				await consumeProxySessionCheck(
					projectRegistryPool(env),
					"organization-key:" + project.id + ":" + principal.user.id,
					{ window: 60, max: 30 },
				)
			).allowed
		)
			throw httpError("TOO_MANY_REQUESTS");
		return workspaceTransaction(env, async (db) =>
			json(
				await machineStore(
					db,
					project.schemaName,
					machineLimits(env),
				).organization(input, principal),
			),
		);
	});
}

/** Publish just the current machine verification key for the exact project. */
export function machineVerificationKeys(slug: string, projectId: string) {
	return apiResponse(async () => {
		const env = await getAuthEnvironment();
		const project = await getProject(slug, env);
		if (project.id !== projectId) throw httpError("NOT_FOUND");
		return workspaceTransaction(env, async (db) => {
			const key = await machineSigning(env, project).current(db);
			return json({ keys: key ? [key] : [] });
		});
	});
}
