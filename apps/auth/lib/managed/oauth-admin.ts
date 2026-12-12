import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import { apiResponse, json, requireSameOrigin } from "../api";
import { getAuthEnvironment } from "../auth-environment";
import { authOrigin } from "../configuration";
import { consoleBody } from "../console/database";
import { projectAccountsOrigins } from "../domains/repository";
import { httpError } from "../http-error";
import { platformCredentialRealm } from "../projects/credential-realm";
import { lockOwnedProjectWorkspaceAdministrator } from "../projects/owned-project-admin-authority";
import type { Project } from "../projects/registry";
import { getProject } from "../projects/registry";
import { requireWorkspacePrincipal } from "../workspaces/authorization";
import { workspaceAudit, workspaceTransaction } from "../workspaces/repository";
import type { ClientDocument, Discovery } from "./oauth-documents";
import {
	approvedPreviewOrigins,
	documentURL,
	parseClientDocument,
	parseDiscovery,
	readOAuthDocument,
} from "./oauth-documents";
import { checkPresetDiscovery } from "./oauth-preset-protocol";
import {
	approveDocument,
	connectionInput,
	disableDocument,
	listDocuments,
	oauthConfiguration,
	readOAuth,
	saveOAuth,
} from "./oauth-storage";
import { platformServiceScope } from "./storage";

const version = z.number().int().nonnegative();
const mutation = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("settings"), settings: connectionInput }),
	z.strictObject({ action: z.literal("inspect"), url: documentURL }),
	z.strictObject({
		action: z.literal("approve"),
		url: documentURL,
		version,
		fingerprint: z.string().regex(/^[\da-f]{64}$/),
	}),
	z.strictObject({ action: z.literal("disable"), url: documentURL, version }),
]);
type Change = z.infer<typeof mutation>;
type Review = { document: ClientDocument; fingerprint: string };
type Resolved = { metadata?: Discovery; review?: Review };

/** Fetch outside of the database transaction. Approvals must match the exact values reviewed. */
export async function resolveOAuthChange(
	change: Change,
	read = readOAuthDocument,
): Promise<Resolved> {
	if (change.action === "disable") return {};
	if (change.action === "settings") {
		if (!change.settings.enabled) return {};
		const issuer = change.settings.issuer;
		try {
			const value = await read(
				issuer.replace(/\/$/, "") + "/.well-known/openid-configuration",
			);
			checkPresetDiscovery(issuer, value);
			return { metadata: parseDiscovery(issuer, value) };
		} catch {
			throw httpError("BAD_REQUEST", {
				message:
					"The issuer must publish compatible OpenID Connect discovery with same-origin HTTPS endpoints.",
			});
		}
	}
	let document: ClientDocument;
	try {
		document = parseClientDocument(change.url, await read(change.url));
	} catch {
		throw httpError("BAD_REQUEST", {
			message:
				"The client document must describe a public HTTPS web app with matching client ID and same-origin callbacks.",
		});
	}
	const fingerprint = createHash("sha256")
		.update(JSON.stringify(document))
		.digest("hex");
	if (change.action === "approve" && change.fingerprint !== fingerprint)
		throw httpError("CONFLICT", {
			message: "The client document changed. Review it again before approving.",
		});
	return { review: { document, fingerprint } };
}

/** Platform and project routes require the current administrator session for reads and writes. */
export function oauthAdministration(request: Request, slug?: string) {
	return apiResponse(async () => {
		if (new URL(request.url).search) throw httpError("BAD_REQUEST");
		const env = await getAuthEnvironment();
		const writing = request.method === "PATCH";
		if (writing) requireSameOrigin(request, env);
		const principal = await requireWorkspacePrincipal(request.headers, env);
		const project = slug === undefined ? null : await getProject(slug, env);
		const { realmId, workspaceId } = project
			? { realmId: project.id, workspaceId: project.workspaceId }
			: platformServiceScope;
		const schema = project?.schemaName ?? "public";
		async function authorize(db: PoolClient) {
			if (
				!(await lockOwnedProjectWorkspaceAdministrator(
					db,
					project ?? platformCredentialRealm,
					principal,
				))
			)
				throw httpError("FORBIDDEN");
		}
		const change = writing ? mutation.parse(await consoleBody(request)) : null;
		let resolved: Resolved = {};
		if (change) {
			await workspaceTransaction(env, authorize);
			resolved = await resolveOAuthChange(change);
		}
		return workspaceTransaction(env, async (db) => {
			await authorize(db);
			const current = project
				? (
						await db.query<
							Pick<Project, "environment" | "primaryOrigin" | "origins">
						>(
							'SELECT environment,"primaryOrigin",origins FROM public."allauthProject" WHERE id=$1',
							[project.id],
						)
					).rows[0]!
				: null;
			const choices = approvedPreviewOrigins(current);
			if (change && change.action !== "inspect") {
				if (change.action === "settings") {
					if (
						change.settings.previews.some((origin) => !choices.includes(origin))
					)
						throw httpError("BAD_REQUEST", {
							message: "Select registered Development origins only.",
						});
					await saveOAuth(db, realmId, env, change.settings, resolved.metadata);
				} else if (change.action === "approve" && resolved.review) {
					await approveDocument(
						db,
						schema,
						resolved.review.document,
						change.version,
					);
				} else if (change.action === "disable") {
					await disableDocument(db, schema, change.url, change.version);
				} else throw httpError("BAD_REQUEST");
				await workspaceAudit(
					db,
					principal.user.id,
					"oauth." + change.action,
					realmId,
					workspaceId,
				);
			}
			const settings = oauthConfiguration(await readOAuth(db, realmId));
			const callbacks =
				project && current
					? [
							current.primaryOrigin + "/api/allauth/callback/allauth_oidc",
							...(await projectAccountsOrigins(project, env, db)).map(
								(origin) => origin + "/api/auth/callback/allauth_oidc",
							),
							...choices
								.filter((origin) => settings.previews.includes(origin))
								.map((origin) => origin + "/api/allauth/callback/allauth_oidc"),
						]
					: [authOrigin(env) + "/api/auth/callback/allauth_oidc"];
			return json({
				settings,
				choices,
				callbacks,
				clients: await listDocuments(db, schema),
				...(change?.action === "inspect" ? { review: resolved.review } : {}),
			});
		});
	});
}
