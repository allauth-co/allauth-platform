import type { Project } from "./registry";
import { checkedProjectSchema, projectSlug } from "./validation";

/** Only the shared issuer can bind account handlers to the platform database. */
export const platformCredentialRealm = Symbol("platform credential storage");
export type CredentialRealm =
	| Pick<Project, "slug" | "schemaName">
	| typeof platformCredentialRealm;
export type CredentialNamespace = string | typeof platformCredentialRealm;

export function credentialNamespace(
	realm: CredentialRealm,
): CredentialNamespace {
	return realm === platformCredentialRealm ? realm : realm.schemaName;
}

export function credentialSchema(namespace: CredentialNamespace) {
	return namespace === platformCredentialRealm
		? "public"
		: checkedProjectSchema(namespace);
}

/** Keep the public auth route and database distinct from registered project routes. */
export function credentialRoute(realm: CredentialRealm, path: string) {
	if (realm === platformCredentialRealm) {
		if (path !== "/api/auth")
			throw new Error("Invalid platform credential route.");
		return "public";
	}
	const slug = projectSlug.parse(realm.slug);
	if (path !== "/api/auth" && path !== `/api/projects/${slug}/auth`)
		throw new Error("Invalid project credential route.");
	return checkedProjectSchema(realm.schemaName);
}

export function credentialCookiePrefix(realm: CredentialRealm) {
	return realm === platformCredentialRealm
		? "better-auth"
		: `allauth_project_${projectSlug.parse(realm.slug)}`;
}

export type ManagedRealm =
	| Pick<Project, "id" | "schemaName" | "slug" | "workspaceId">
	| typeof platformCredentialRealm;

export function managementPath(realm: CredentialRealm) {
	return realm === platformCredentialRealm
		? "/api/auth"
		: `/api/projects/${projectSlug.parse(realm.slug)}/auth`;
}
