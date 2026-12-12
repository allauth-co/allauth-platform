import { randomUUID } from "node:crypto";
import { SignJWT } from "jose";
import type { PoolClient } from "pg";
import type { ManagedOptions } from "../managed/phone";
import type {
	ProjectSession,
	ProjectUser,
} from "../projects/owned-project-engine-store";
import type { Project } from "../projects/registry";
import { templateSigner } from "./keys";
import { templateProject } from "./project";
import type { TemplateSubject } from "./settings";
import { projectClaims, templateList } from "./settings";

interface Issuance {
	project: Pick<Project, "schemaName" | "slug">;
	services: ManagedOptions;
	callerOrigin: string | null;
	current: { user: ProjectUser; session: ProjectSession; token: string };
	template: string;
	requireMfa: boolean;
}

/** Issue only from the ordinary cookie session admitted by the matching native project engine. */
export async function issueProjectJwt(client: PoolClient, input: Issuance) {
	const { current, callerOrigin, services, project } = input;
	const {
		env,
		scope: { realmId: id, workspaceId },
	} = services;
	const scope = await templateProject(
		client,
		{ ...project, id, workspaceId },
		env,
	);
	if (!scope || !callerOrigin || !scope.origins.includes(callerOrigin))
		return null;
	const settings = (
		await client.query<{
			templates: unknown;
			publicKey: unknown;
			privateKey: string;
		}>(
			`SELECT templates,"publicKey","privateKey" FROM ${scope.table} WHERE "projectId"=$1 FOR SHARE`,
			[id],
		)
	).rows[0];
	if (!settings) return null;
	const template = templateList
		.parse(settings.templates)
		.find((item) => item.name === input.template);
	if (!template?.enabled || !scope.audiences.includes(template.audience))
		return null;
	const user = (
		await client.query<TemplateSubject & { expiresAt: Date }>(
			`SELECT u.id,u.name,u.email,u.username,s."activeOrganizationId",s."expiresAt"
		 FROM "session" s JOIN "user" u ON u.id=s."userId"
		 WHERE s.id=$1 AND s.token=$2 AND u.id=$3 AND u.email=$4 AND u."emailVerified"
		 AND s."expiresAt">clock_timestamp() AND s."impersonatedBy" IS NULL
		 AND u."isAnonymous" IS DISTINCT FROM TRUE AND u.banned IS DISTINCT FROM TRUE
		 AND u."directoryDisabled" IS DISTINCT FROM TRUE AND (NOT $5::boolean OR u."twoFactorEnabled")
		 FOR SHARE OF u,s`,
			[
				current.session.id,
				current.token,
				current.user.id,
				current.user.email,
				input.requireMfa,
			],
		)
	).rows[0];
	if (!user) return null;
	if (
		template.claims.includes("organization_id") &&
		(!user.activeOrganizationId ||
			!(
				await client.query(
					`SELECT 1 FROM member WHERE "organizationId"=$1 AND "userId"=$2 FOR SHARE`,
					[user.activeOrganizationId, user.id],
				)
			).rowCount)
	)
		return null;
	const { kid, key } = await templateSigner(
		env,
		id,
		settings.publicKey,
		settings.privateKey,
	);
	const claims = projectClaims(
		template,
		user,
		scope.issuer,
		randomUUID(),
		Math.floor(Date.now() / 1000),
		Math.floor(user.expiresAt.getTime() / 1000),
	);
	if (!claims) return null;
	const jwt = await new SignJWT(claims)
		.setProtectedHeader({ alg: "ES256", typ: "allauth-template+jwt", kid })
		.sign(key);
	if (jwt.length > 4096 || Date.now() >= claims.exp * 1000) return null;
	return { jwt, expiresAt: new Date(claims.exp * 1000).toISOString() };
}
