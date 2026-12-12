import { createHmac, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import { httpError } from "../http-error";
import {
	openLegacyUnversionedRecord,
	sealLegacyUnversionedRecord,
} from "../legacy-encrypted-record";
import type { Project } from "../projects/registry";
import { checkedProjectSchema, projectOrigin } from "../projects/validation";
import type { WorkspaceDatabase } from "../workspaces/authorization";
import type { ClientDocument, Discovery } from "./oauth-documents";
import {
	approvedPreviewOrigins,
	issuerURL,
	parseDiscovery,
	providerLabel,
} from "./oauth-documents";

const clientId = z
	.string()
	.min(1)
	.max(256)
	.regex(/^[!-~]+$/);
const secret = z
	.string()
	.min(1)
	.max(2048)
	.regex(/^[!-~]+$/);
const previews = z.array(projectOrigin).max(10);
const base = {
	version: z.number().int().nonnegative(),
	popup: z.boolean(),
	previews,
};
export const connectionInput = z.discriminatedUnion("enabled", [
	z.strictObject({ ...base, enabled: z.literal(false) }),
	z.strictObject({
		...base,
		enabled: z.literal(true),
		label: providerLabel,
		issuer: issuerURL,
		clientId,
		secret: secret.optional(),
	}),
]);
const storedPolicy = z.strictObject({
	popup: z.boolean(),
	previews,
	provider: z
		.strictObject({
			enabled: z.boolean(),
			label: providerLabel,
			clientId,
			encryptedSecret: z.string().min(1),
			metadata: z
				.object({ issuer: issuerURL })
				.passthrough()
				.transform((metadata) => parseDiscovery(metadata.issuer, metadata)),
		})
		.optional(),
});
type Stored = { version: number; policy: z.infer<typeof storedPolicy> };

function encryptionKey(
	env: AuthEnvironment,
	realmId: string,
	issuer: string,
	id: string,
) {
	const key = setting(env, "ALLAUTH_AUTH_SECRET");
	if (key.length < 32) throw new Error("OAuth credential key unavailable.");
	return createHmac("sha256", key)
		.update(JSON.stringify(["allauth:oidc", realmId, issuer, id]))
		.digest("hex");
}

function conflict() {
	return httpError("CONFLICT", {
		message: "OAuth settings changed. Reload before saving.",
	});
}

/** A missing row means every optional feature is off. */
export async function readOAuth(
	db: WorkspaceDatabase,
	realmId: string,
): Promise<Stored> {
	const row = (
		await db.query<{ version: number; policy: unknown }>(
			'SELECT version, policy FROM public.oauth_integration WHERE "realmId"=$1',
			[realmId],
		)
	).rows[0];
	return row
		? { version: row.version, policy: storedPolicy.parse(row.policy) }
		: { version: 0, policy: { popup: false, previews: [] } };
}

/** The console sees credential presence, never the secret or ciphertext. */
export function oauthConfiguration({ version, policy }: Stored) {
	const provider = policy.provider;
	return {
		version,
		popup: policy.popup,
		previews: policy.previews,
		enabled: provider?.enabled === true,
		label: provider?.label,
		issuer: provider?.metadata.issuer,
		clientId: provider?.clientId,
		hasSecret: Boolean(provider?.encryptedSecret),
	};
}

/** Only verified proxy origins that are still in the current project registry are eligible. */
export function providerOptions(
	{ policy, version }: Stored,
	realmId: string,
	env: AuthEnvironment,
	base: string,
	project?: Project,
) {
	const { provider, popup, previews } = policy;
	const allowed = project
		? approvedPreviewOrigins(project).filter((origin) =>
				previews.includes(origin),
			)
		: [];
	return {
		...(popup ? { oauthPopup: true } : {}),
		...(allowed.length ? { previewOrigins: allowed } : {}),
		...(provider?.enabled
			? {
					allauth_oidc: {
						label: provider.label,
						metadata: provider.metadata,
						version,
						clientId: provider.clientId,
						redirectURI: base + "/callback/allauth_oidc",
						clientSecret: openLegacyUnversionedRecord(
							provider.encryptedSecret,
							encryptionKey(
								env,
								realmId,
								provider.metadata.issuer,
								provider.clientId,
							),
						),
					},
				}
			: {}),
	};
}

/** Preserve the issuer and client namespace of linked identities across rotations and deactivation. */
export async function saveOAuth(
	db: PoolClient,
	realmId: string,
	env: AuthEnvironment,
	input: z.input<typeof connectionInput>,
	metadata?: Discovery,
) {
	const value = connectionInput.parse(input);
	const before = await readOAuth(db, realmId);
	if (before.version !== value.version) throw conflict();
	const existing = before.policy.provider;
	let provider = existing && { ...existing, enabled: false };
	if (value.enabled) {
		if (!metadata || metadata.issuer !== value.issuer)
			throw httpError("BAD_REQUEST");
		if (
			existing &&
			(existing.metadata.issuer !== value.issuer ||
				existing.clientId !== value.clientId)
		)
			throw httpError("CONFLICT", {
				message:
					"The configured issuer and client ID identify existing accounts. Only the label and secret can change.",
			});
		const encryptedSecret = value.secret
			? sealLegacyUnversionedRecord(
					value.secret,
					encryptionKey(env, realmId, value.issuer, value.clientId),
				)
			: existing?.encryptedSecret;
		if (!encryptedSecret)
			throw httpError("BAD_REQUEST", {
				message: "Enter the provider client secret.",
			});
		provider = {
			enabled: true,
			label: value.label,
			metadata,
			clientId: value.clientId,
			encryptedSecret,
		};
	}
	const policy = storedPolicy.parse({
		provider,
		popup: value.popup,
		previews: [...new Set(value.previews)],
	});
	const result = await db.query(
		value.version === 0
			? 'INSERT INTO public.oauth_integration ("realmId",version,policy) VALUES ($1,1,$2) ON CONFLICT DO NOTHING'
			: 'UPDATE public.oauth_integration SET version=version+1,policy=$2,"updatedAt"=NOW() WHERE "realmId"=$1 AND version=$3',
		value.version === 0 ? [realmId, policy] : [realmId, policy, value.version],
	);
	if (!result.rowCount) throw conflict();
}

const schema = (name: string) =>
	name === "public" ? name : checkedProjectSchema(name);
const imported =
	'"clientDiscoveryId"="clientId" AND "referenceId"=\'allauth:cimd\'';

/** Read approved clients from the active issuer store. */
export async function listDocuments(db: WorkspaceDatabase, realm: string) {
	return (
		await db.query<{
			clientId: string;
			name: string;
			version: number;
			disabled: boolean;
			redirectUris: string[];
			scopes: string[];
		}>(
			`SELECT "clientId",name,disabled,"redirectUris",scopes,(metadata->>'documentVersion')::int AS version
		FROM "${schema(realm)}"."oauthClient" WHERE ${imported} ORDER BY "clientId"`,
		)
	).rows;
}

/** Only explicit admin approvals can add or refresh URL-identified public clients. */
export async function approveDocument(
	db: PoolClient,
	realm: string,
	document: ClientDocument,
	version: number,
) {
	const table = `"${schema(realm)}"."oauthClient"`;
	const params = [
		document.client_id,
		document.client_name,
		JSON.stringify(document.redirect_uris),
		JSON.stringify(document.scope.split(" ")),
		{ documentVersion: version + 1 },
	];
	const result =
		version === 0
			? await db.query(
					`INSERT INTO ${table} (id,"clientId","clientDiscoveryId","referenceId",name,"redirectUris",scopes,metadata,
			"grantTypes","responseTypes","tokenEndpointAuthMethod","applicationType","requirePKCE","skipConsent",disabled,"createdAt","updatedAt")
			VALUES ($6,$1,$1,'allauth:cimd',$2,$3,$4,$5,'["authorization_code"]','["code"]','none','web',true,false,false,NOW(),NOW())
			ON CONFLICT ("clientId") DO NOTHING`,
					[...params, randomUUID()],
				)
			: await db.query(
					`UPDATE ${table} SET name=$2,"redirectUris"=$3,scopes=$4,metadata=$5,disabled=false,"updatedAt"=NOW()
			WHERE "clientId"=$1 AND ${imported} AND (metadata->>'documentVersion')::int=$6`,
					[...params, version],
				);
	if (!result.rowCount) throw conflict();
}

/** Disable new grants and revoke saved user authorizations in the same transaction. */
export async function disableDocument(
	db: PoolClient,
	realm: string,
	url: string,
	version: number,
) {
	const namespace = schema(realm);
	const result = await db.query(
		`UPDATE "${namespace}"."oauthClient" SET disabled=true,metadata=jsonb_build_object('documentVersion',$2::int+1),"updatedAt"=NOW()
		WHERE "clientId"=$1 AND ${imported} AND (metadata->>'documentVersion')::int=$2 AND disabled=false`,
		[url, version],
	);
	if (!result.rowCount) throw conflict();
	for (const table of ["oauthConsent", "oauthAccessToken", "oauthRefreshToken"])
		await db.query(
			`DELETE FROM "${namespace}"."${table}" WHERE "clientId"=$1`,
			[url],
		);
}
