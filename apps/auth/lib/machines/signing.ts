import { SignJWT } from "jose";
import type { PoolClient } from "pg";
import type { AuthEnvironment } from "../configuration";
import { authOrigin } from "../configuration";
import { httpError } from "../http-error";
import {
	createTemplateKey,
	publicJwk,
	templateSigner,
} from "../jwt-templates/keys";
import { checkedProjectSchema } from "../projects/validation";

type Project = { id: string; slug: string; schemaName: string };
type Grant = {
	id: string;
	machineId: string;
	audience: string;
	scopes: string[];
	expiresAt: Date;
};

/** Dedicated key namespace, audience and issuer for machine tokens. No user or OAuth keys. */
export function machineSigning(env: AuthEnvironment, project: Project) {
	const issuer =
		authOrigin(env) +
		"/api/projects/" +
		project.slug +
		"/machines/" +
		project.id;
	const purpose = "machine:" + project.id;
	const schema = '"' + checkedProjectSchema(project.schemaName) + '"';
	const policy = schema + '."allauthMachinePolicy"';
	const tokens = schema + '."allauthMachineToken"';

	async function current(db: PoolClient) {
		const row = (
			await db.query<{ key: unknown }>(
				`SELECT "signingPublic" AS key FROM ${policy} FOR SHARE`,
			)
		).rows[0];
		return row?.key ? publicJwk.parse(row.key) : null;
	}
	// Admin changes already hold the policy row for update. Block stale changes and
	// revoke online verification immediately, leaving opaque grants undisturbed.
	async function update(
		db: PoolClient,
		expected: string | null,
		enabled: boolean,
	) {
		const prior = await current(db);
		if ((prior?.kid ?? null) !== expected) throw httpError("CONFLICT");
		const key = enabled ? await createTemplateKey(env, purpose) : null;
		await db.query(
			`UPDATE ${policy} SET "signingPrivate"=$1,"signingPublic"=$2`,
			[key?.privateKey ?? null, key?.publicKey ?? null],
		);
		await db.query(`DELETE FROM ${tokens} WHERE "signingKid" IS NOT NULL`);
	}
	async function sign(db: PoolClient, record: Grant, ttl: number) {
		const row = (
			await db.query<{ privateKey: string; publicKey: unknown }>(
				`SELECT "signingPrivate" AS "privateKey", "signingPublic" AS "publicKey" FROM ${policy} WHERE "signingPrivate" IS NOT NULL FOR SHARE`,
			)
		).rows[0];
		if (!row) throw httpError("FORBIDDEN");
		const { kid, key } = await templateSigner(
			env,
			purpose,
			row.publicKey,
			row.privateKey,
		);
		const now = Math.floor(Date.now() / 1000);
		const exp = Math.min(
			Math.floor(record.expiresAt.getTime() / 1000),
			now + ttl,
			now + 60,
		);
		if (exp <= now) throw httpError("FORBIDDEN");
		const token = await new SignJWT({ scope: record.scopes.join(" ") })
			.setProtectedHeader({ alg: "ES256", typ: "allauth-machine+jwt", kid })
			.setIssuer(issuer)
			.setAudience(record.audience)
			.setSubject(record.machineId)
			.setJti(record.id)
			.setIssuedAt(now)
			.setExpirationTime(exp)
			.sign(key);
		return { token, kid, expiresAt: new Date(exp * 1000) };
	}
	return { issuer, current, update, sign };
}
