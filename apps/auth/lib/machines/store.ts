// cspell:words aamk aamt aaok
import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import type * as z from "zod";
import type { ControlPrincipal } from "../control/types";
import { httpError } from "../http-error";
import {
	hasOrganizationPermission,
	organizationRolePermissions,
} from "../projects/owned-project-organization-access";
import { checkedProjectSchema } from "../projects/validation";
import type {
	adminInput,
	machineInput,
	machineLimits,
	organizationInput,
} from "./policy";
import type { machineSigning } from "./signing";

type Limits = ReturnType<typeof machineLimits>;
type Admin = z.infer<typeof adminInput>;
type MachineInput = z.infer<typeof machineInput>;
type Organization = z.infer<typeof organizationInput>;
type AccessKey = {
	id: string;
	name: string;
	organizationId: string;
	audience: string;
	scopes: string[];
	expiresAt: Date;
};
type Machine = {
	id: string;
	name: string;
	organizationScopes: string[];
	version: number;
	expiresAt: Date;
};
type Grant = { machineId: string; audience: string; scopes: string[] };
const hash = (key: string) => createHash("sha256").update(key).digest("hex");
const secret = (prefix: "aamk" | "aamt" | "aaok") =>
	prefix + "_" + randomBytes(32).toString("base64url");
const machineFields = 'id,name,"organizationScopes",version,"expiresAt"';
const organizationFields =
	'id,name,"organizationId",audience,scopes,"expiresAt"';
const grantFields = '"machineId",audience,scopes';

/** All operations must share a single transaction with the caller's authority check. */
export function machineStore(
	db: PoolClient,
	schemaName: string,
	limits: Limits,
	signing?: ReturnType<typeof machineSigning>,
) {
	const schema = '"' + checkedProjectSchema(schemaName) + '"';
	const machines = schema + '."allauthMachine"';
	const policy = schema + '."allauthMachinePolicy"';
	const grants = schema + '."allauthMachineGrant"';
	const tokens = schema + '."allauthMachineToken"';
	const keys = schema + '."allauthOrganizationAccessKey"';

	// Management updates fence issuance and verification until revocations have committed.
	async function active(write: boolean) {
		return (
			(
				await db.query(
					`SELECT enabled FROM ${policy} FOR ${write ? "UPDATE" : "SHARE"}`,
				)
			).rowCount === 1
		);
	}
	async function list() {
		const enabled = await active(false);
		const identities = enabled
			? (
					await db.query<Machine>(
						`SELECT ${machineFields} FROM ${machines} ORDER BY name,id`,
					)
				).rows
			: [];
		const permissions = enabled
			? (
					await db.query<Grant>(
						`SELECT ${grantFields} FROM ${grants} ORDER BY "machineId",audience`,
					)
				).rows
			: [];
		const signer =
			enabled && signing
				? {
						issuer: signing.issuer,
						kid: (await signing.current(db))?.kid ?? null,
					}
				: null;
		return {
			signer,
			enabled,
			machines: identities,
			grants: permissions,
			limits,
		};
	}
	async function administer(input: Admin) {
		if (input.action === "enable") {
			await db.query(
				`INSERT INTO ${policy}(enabled) VALUES (true) ON CONFLICT DO NOTHING`,
			);
			return {};
		}
		if (!(await active(true))) throw httpError("NOT_FOUND");
		switch (input.action) {
			case "signingKey":
				if (!signing) throw httpError("FORBIDDEN");
				await signing.update(db, input.kid, input.enabled);
				return {};
			case "disable":
				await db.query(`DELETE FROM ${policy}`);
				return {};
			case "create": {
				if (
					(
						await db.query(`SELECT id FROM ${machines} LIMIT $1`, [
							limits.perProject,
						])
					).rows.length >= limits.perProject
				)
					throw httpError("CONFLICT", {
						message: "This project has reached its machine limit.",
					});
				const key = secret("aamk");
				const machine = (
					await db.query<Machine>(
						`INSERT INTO ${machines}(id,name,"keyHash","organizationScopes","expiresAt")
					VALUES ($1,$2,$3,$4,clock_timestamp()+$5*interval '1 day') RETURNING ${machineFields}`,
						[
							randomUUID(),
							input.name,
							hash(key),
							input.organizationScopes,
							input.expiresInDays,
						],
					)
				).rows[0]!;
				return { key, machine };
			}
			case "rotate": {
				const key = secret("aamk");
				const machine = (
					await db.query<Machine>(
						`UPDATE ${machines} SET "keyHash"=$1,version=version+1,"expiresAt"=clock_timestamp()+$2*interval '1 day'
					WHERE id=$3 AND version=$4 RETURNING ${machineFields}`,
						[hash(key), input.expiresInDays, input.id, input.version],
					)
				).rows[0];
				if (!machine)
					throw httpError("CONFLICT", {
						message: "Refresh the list before rotating this key.",
					});
				await db.query(
					`DELETE FROM ${tokens} WHERE "machineId"=$1 OR audience=$1`,
					[machine.id],
				);
				return { key, machine };
			}
			case "revoke":
				if (
					!(await db.query(`DELETE FROM ${machines} WHERE id=$1`, [input.id]))
						.rowCount
				)
					throw httpError("NOT_FOUND");
				return {};
			case "grant":
			case "withdraw": {
				const { machineId, audience } = input;
				if (machineId === audience) throw httpError("BAD_REQUEST");
				// Deleting the edge first invalidates its outstanding tokens, even if later restored.
				await db.query(
					`DELETE FROM ${grants} WHERE "machineId"=$1 AND audience=$2`,
					[machineId, audience],
				);
				if (input.action === "grant") {
					const issued = await db.query(
						`INSERT INTO ${grants} (${grantFields})
						SELECT $1::uuid,$2::uuid,$3::text[] WHERE
						(SELECT count(*) FROM ${machines} WHERE id IN ($1,$2) AND "expiresAt">clock_timestamp())=2`,
						[machineId, audience, input.scopes],
					);
					if (!issued.rowCount) throw httpError("NOT_FOUND");
				}
				return {};
			}
		}
	}
	async function operate(
		input: MachineInput,
		{ key, bearer }: { key: string; bearer: string },
	) {
		if (!(await active(false))) throw httpError("UNAUTHORIZED");
		const machine = (
			await db.query<Machine>(
				`SELECT ${machineFields} FROM ${machines} WHERE "keyHash"=$1 AND "expiresAt">clock_timestamp()${input.action === "issue" || input.action === "issueJwt" ? " FOR UPDATE" : ""}`,
				[hash(key)],
			)
		).rows[0];
		if (!machine) throw httpError("UNAUTHORIZED");
		if (input.action === "issue" || input.action === "issueJwt") {
			await db.query(
				`DELETE FROM ${tokens} WHERE "machineId"=$1 AND "expiresAt"<=clock_timestamp()`,
				[machine.id],
			);
			const {
				rows: [usage],
			} = await db.query<{ count: number }>(
				`SELECT count(*)::int AS count FROM ${tokens} WHERE "machineId"=$1`,
				[machine.id],
			);
			if (!usage || usage.count >= limits.tokensPerMachine)
				throw httpError("TOO_MANY_REQUESTS");
			const token = secret("aamt");
			const record = (
				await db.query<Grant & { id: string; expiresAt: Date }>(
					`INSERT INTO ${tokens} (id,"machineId",audience,scopes,"tokenHash","expiresAt")
				SELECT $1,g."machineId",g.audience,$2::text[],$3,
				  least(clock_timestamp()+$4*interval '1 second',src."expiresAt",dst."expiresAt")
				FROM ${grants} g JOIN ${machines} src ON g."machineId"=src.id JOIN ${machines} dst ON g.audience=dst.id
				WHERE g."machineId"=$5 AND g.audience=$6 AND g.scopes @> $2::text[]
				AND src."expiresAt">clock_timestamp() AND dst."expiresAt">clock_timestamp()
				RETURNING id,${grantFields},"expiresAt"`,
					[
						randomUUID(),
						input.scopes,
						hash(token),
						input.expiresInSeconds,
						machine.id,
						input.audience,
					],
				)
			).rows[0];
			if (!record) throw httpError("FORBIDDEN");
			if (input.action === "issueJwt") {
				if (!signing) throw httpError("FORBIDDEN");
				const signed = await signing.sign(db, record, input.expiresInSeconds);
				await db.query(
					`UPDATE ${tokens} SET "tokenHash"=$2,"signingKid"=$3,"expiresAt"=$4 WHERE id=$1`,
					[record.id, hash(signed.token), signed.kid, signed.expiresAt],
				);
				return { ...record, token: signed.token, expiresAt: signed.expiresAt };
			}
			return { ...record, token };
		}
		if (input.action === "revoke") {
			if (
				!(
					await db.query(
						`DELETE FROM ${tokens} WHERE id=$1 AND ("machineId"=$2 OR audience=$2)`,
						[input.id, machine.id],
					)
				).rowCount
			)
				throw httpError("NOT_FOUND");
			return { revoked: true };
		}
		if (input.action === "verifyOrganizationKey") {
			const record = (
				await db.query<AccessKey>(
					`SELECT ${organizationFields} FROM ${keys} WHERE "keyHash"=$1 AND audience=$2 AND "organizationId"=$3
				AND scopes @> $4::text[] AND "expiresAt">clock_timestamp() FOR SHARE`,
					[hash(bearer), machine.id, input.organizationId, input.scopes],
				)
			).rows[0];
			if (!record) throw httpError("UNAUTHORIZED");
			return { kind: "organization", ...record };
		}
		const record = (
			await db.query<Grant & { id: string; expiresAt: Date }>(
				`SELECT id,${grantFields},"expiresAt" FROM ${tokens}
			WHERE "tokenHash"=$1 AND audience=$2 AND scopes @> $3::text[] AND "expiresAt">clock_timestamp()
			AND ("signingKid" IS NOT NULL)=$4 FOR SHARE`,
				[hash(bearer), machine.id, input.scopes, input.action === "verifyJwt"],
			)
		).rows[0];
		if (!record) throw httpError("UNAUTHORIZED");
		return { kind: "machine", ...record };
	}

	async function organization(
		input: Organization,
		principal: ControlPrincipal,
	) {
		if (!(await active(input.action !== "list"))) throw httpError("NOT_FOUND");
		const { organizationId } = input;
		const member = (
			await db.query<{ role: string }>(
				`SELECT m.role FROM ${schema}."member" m JOIN ${schema}."user" u ON m."userId"=u.id
			 JOIN ${schema}."session" s ON s."userId"=u.id
			 WHERE m."organizationId"=$1 AND u.id=$2 AND s.id=$3 AND u."emailVerified"=true
			 AND u.banned IS DISTINCT FROM TRUE AND u."directoryDisabled" IS DISTINCT FROM TRUE AND u."isAnonymous" IS DISTINCT FROM TRUE
			 AND s."impersonatedBy" IS NULL AND s."expiresAt">clock_timestamp() FOR SHARE OF m,u,s`,
				[organizationId, principal.user.id, principal.session.id],
			)
		).rows[0];
		if (
			!member ||
			principal.session.impersonatedBy ||
			principal.session.userId !== principal.user.id
		)
			throw httpError("FORBIDDEN");
		if (!member.role.split(",").includes("owner")) {
			const roles = organizationRolePermissions(
				(
					await db.query<{ role: string; permission: string }>(
						`SELECT role,permission FROM ${schema}."organizationRole" WHERE "organizationId"=$1 FOR SHARE`,
						[organizationId],
					)
				).rows,
			);
			const actions = {
				list: ["read"],
				create: ["create"],
				rotate: ["create", "delete"],
				revoke: ["delete"],
			};
			if (
				!roles ||
				!hasOrganizationPermission(roles, member.role, {
					apiKey: actions[input.action],
				})
			)
				throw httpError("FORBIDDEN");
		}
		if (input.action === "list") {
			return {
				keys: (
					await db.query<AccessKey>(
						`SELECT ${organizationFields} FROM ${keys} WHERE "organizationId"=$1 AND "expiresAt">clock_timestamp() ORDER BY name,id`,
						[organizationId],
					)
				).rows,
			};
		}
		const keyId = input.action === "create" ? randomUUID() : input.id;
		let result: { credential: AccessKey; key: string } | { revoked: true };
		if (input.action === "revoke") {
			if (
				!(
					await db.query(
						`DELETE FROM ${keys} WHERE id=$1 AND "organizationId"=$2`,
						[input.id, organizationId],
					)
				).rowCount
			)
				throw httpError("NOT_FOUND");
			result = { revoked: true };
		} else {
			const key = secret("aaok");
			let credential: AccessKey | undefined;
			if (input.action === "create") {
				await db.query(
					`DELETE FROM ${keys} WHERE "organizationId"=$1 AND "expiresAt"<=clock_timestamp()`,
					[organizationId],
				);
				if (
					(
						await db.query(
							`SELECT id FROM ${keys} WHERE "organizationId"=$1 LIMIT $2`,
							[organizationId, limits.perOrganization],
						)
					).rows.length >= limits.perOrganization
				)
					throw httpError("CONFLICT", {
						message: "This organization has reached its key limit.",
					});
				credential = (
					await db.query<AccessKey>(
						`INSERT INTO ${keys}(id,"organizationId",audience,name,scopes,"keyHash","expiresAt")
					SELECT $1,$2,m.id,$3,$4::text[],$5,clock_timestamp()+$6*interval '1 day'
					FROM ${machines} m WHERE m.id=$7 AND m."organizationScopes" @> $4::text[] AND m."expiresAt">clock_timestamp()
					RETURNING ${organizationFields}`,
						[
							keyId,
							organizationId,
							input.name,
							input.scopes,
							hash(key),
							input.expiresInDays,
							input.audience,
						],
					)
				).rows[0];
			} else {
				credential = (
					await db.query<AccessKey>(
						`UPDATE ${keys} SET "keyHash"=$1, "expiresAt"=clock_timestamp()+$2*interval '1 day'
					WHERE id=$3 AND "organizationId"=$4 AND "expiresAt">clock_timestamp() RETURNING ${organizationFields}`,
						[hash(key), input.expiresInDays, input.id, organizationId],
					)
				).rows[0];
			}
			if (!credential) throw httpError("FORBIDDEN");
			result = { credential, key };
		}
		await db.query(
			`INSERT INTO ${schema}."allauthAudit"(id,"actorId",action,"targetId","organizationId","createdAt")
			VALUES($1,$2,$3,$4,$5,clock_timestamp())`,
			[
				randomUUID(),
				principal.user.id,
				"organization.key." + input.action,
				keyId,
				organizationId,
			],
		);
		return result;
	}
	return { list, administer, operate, organization };
}
