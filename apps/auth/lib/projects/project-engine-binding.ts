import {
	developmentEncryptedSamlApprovalsSetting,
	encryptedSamlApprovalSetting,
	productionEncryptedSamlApprovalsSetting,
	projectEngineIdPattern,
	protectedEncryptedSamlApprovalsSetting,
	protectedProjectEngineRevisionsSetting,
	readProjectEngineApprovalValue,
	readProjectEngineRevisions,
} from "../../scripts/project-engine-rollout-selection.mjs";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import { platformWorkspaceId } from "../workspaces/types";
import type { Project } from "./registry";

export type ProjectEngineBinding = Pick<
	Project,
	| "id"
	| "environment"
	| "workspaceId"
	| "schemaName"
	| "projectEngineFenced"
	| "projectEngineNativeFromCreation"
>;

function exactProjectSchema(project: ProjectEngineBinding) {
	return (
		projectEngineIdPattern.test(project.id) &&
		project.schemaName === `allauth_project_${project.id.replaceAll("-", "")}`
	);
}

export function protectedInternalProject(project: ProjectEngineBinding) {
	return (
		project.environment === "development" &&
		project.workspaceId === platformWorkspaceId &&
		project.projectEngineFenced !== true &&
		exactProjectSchema(project)
	);
}

export function projectEngineEnrollment(project: ProjectEngineBinding) {
	if (
		project.projectEngineFenced !== true ||
		!projectEngineIdPattern.test(project.workspaceId) ||
		!exactProjectSchema(project)
	)
		return;
	if (project.environment === "production") return "production";
	if (
		project.environment === "development" &&
		project.workspaceId !== platformWorkspaceId
	)
		return "development";
}

export function singleProtectedApprovalApplies(
	project: ProjectEngineBinding,
	env: AuthEnvironment,
) {
	return (
		project.projectEngineNativeFromCreation !== true ||
		setting(env, "ALLAUTH_PROJECT_ENGINE_INTERNAL_ID").trim() === project.id
	);
}

export function mappedProtectedRevision(
	project: ProjectEngineBinding,
	env: AuthEnvironment,
) {
	if (protectedInternalProject(project)) {
		return readProjectEngineRevisions(
			setting(env, protectedProjectEngineRevisionsSetting),
			"protected",
		).get(project.id);
	}
}

export function projectSamlApprovalValue(
	project: ProjectEngineBinding,
	env: AuthEnvironment,
) {
	if (mappedProtectedRevision(project, env) !== undefined)
		return readProjectEngineApprovalValue(
			setting(env, protectedEncryptedSamlApprovalsSetting),
			project.id,
		);
	if (protectedInternalProject(project))
		return singleProtectedApprovalApplies(project, env)
			? setting(env, encryptedSamlApprovalSetting).trim()
			: "";
	const enrollment = projectEngineEnrollment(project);
	if (!enrollment) return "";
	return readProjectEngineApprovalValue(
		setting(
			env,
			enrollment === "production"
				? productionEncryptedSamlApprovalsSetting
				: developmentEncryptedSamlApprovalsSetting,
		),
		project.id,
	);
}
