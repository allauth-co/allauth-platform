import type { Pool, PoolClient } from "pg";
import { isPlatformAdmin } from "./configuration";
import type { OwnedProjectAccountDeletionOptions } from "./projects/owned-project-account-deletion";
import { accountLinkError } from "./projects/owned-project-account-links";

async function soleWorkspaceOwner(
	database: Pick<PoolClient, "query">,
	userId: string,
) {
	const result = await database.query(
		`SELECT 1 FROM public."allauthWorkspace" w
		 JOIN public."allauthWorkspaceMember" owner ON owner."workspaceId"=w.id AND owner."userId"=$1 AND owner.role='owner'
		 WHERE w.protected=false AND NOT EXISTS (
		   SELECT 1 FROM public."allauthWorkspaceMember" successor WHERE successor."workspaceId"=w.id AND successor.role='owner' AND successor."userId"<>$1
		 ) LIMIT 1`,
		[userId],
	);
	return Boolean(result.rowCount);
}

/** Require another owner for each workspace, including after concurrent account and membership changes. */
export function createPlatformDeletionGuard(
	database: Pool,
	actor: "self" | "administrator",
): OwnedProjectAccountDeletionOptions["beforeDelete"] {
	return async ({ user }) => {
		if (actor === "self" && isPlatformAdmin(user))
			return accountLinkError(
				403,
				"FORBIDDEN",
				"Platform administrators must be managed through the administration console.",
			);
		if (await soleWorkspaceOwner(database, user.id))
			return accountLinkError(
				409,
				"CONFLICT",
				"Transfer workspace ownership before deleting this account.",
			);
		return {
			async verify(client) {
				const target = await client.query(
					'SELECT role,"emailVerified",banned FROM public."user" WHERE id=$1 FOR UPDATE',
					[user.id],
				);
				if (
					!target.rows[0] ||
					(actor === "self" && isPlatformAdmin(target.rows[0]))
				)
					return false;
				await client.query(
					`SELECT w.id FROM public."allauthWorkspace" w JOIN public."allauthWorkspaceMember" m ON m."workspaceId"=w.id
					 WHERE m."userId"=$1 AND m.role='owner' AND w.protected=false ORDER BY w.id FOR UPDATE OF w`,
					[user.id],
				);
				return !(await soleWorkspaceOwner(client, user.id));
			},
		};
	};
}
