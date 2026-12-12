import type { PoolClient } from "pg";
import type { AuthEnvironment } from "../configuration";
import { authOrigin } from "../configuration";
import type { Project } from "../projects/registry";
import { checkedProjectSchema } from "../projects/validation";
import { templateAudience } from "./settings";

type Binding = Pick<Project, "id" | "slug" | "schemaName" | "workspaceId">;

/** Recheck the immutable tenant binding and registered audiences under the same transaction lock. */
export async function templateProject(
	client: PoolClient,
	project: Binding,
	env: AuthEnvironment,
) {
	const { id, slug, schemaName, workspaceId } = project;
	const registry = (
		await client.query<
			Pick<Project, "environment" | "origins" | "primaryOrigin">
		>(
			`SELECT environment,origins,"primaryOrigin" FROM public."allauthProject"
		 WHERE id=$1 AND slug=$2 AND "schemaName"=$3 AND "workspaceId"=$4 FOR SHARE`,
			[id, slug, schemaName, workspaceId],
		)
	).rows[0];
	if (!registry) return null;
	const platform = authOrigin(env);
	const issuer = `${platform}/api/projects/${slug}/jwt-templates/${id}`;
	const origins = [
		...new Set([registry.primaryOrigin, ...registry.origins]),
	].filter((origin) => origin !== platform);
	return {
		issuer,
		jwksUrl: issuer + "/jwks",
		environment: registry.environment,
		origins,
		audiences: origins.filter(
			(origin) => templateAudience.safeParse(origin).success,
		),
		table: `"${checkedProjectSchema(schemaName)}"."allauthJwtTemplateSettings"`,
	};
}
