// cspell:words aabk
import { createHash, randomBytes, randomUUID } from "node:crypto";
import * as z from "zod";
import { httpError } from "../http-error";
import type { WorkspaceDatabase } from "../workspaces/authorization";

export const backendCredentialScope = z.enum([
	"directory:read",
	"organizations:manage",
]);

export const backendCredentialInput = z
	.object({
		name: z.string().trim().min(1).max(100),
		expiresInDays: z.number().int().min(1).max(90).default(90),
		scope: backendCredentialScope.default("directory:read"),
	})
	.strict();
const hash = (key: string) => createHash("sha256").update(key).digest("hex");
const projection = 'id,name,scope,version,"expiresAt","revokedAt","createdAt"';

/** Each service credential permits only its named server-side scope in one project. */
export function backendCredentialRepository(database: WorkspaceDatabase) {
	return {
		async list(projectId: string) {
			return {
				credentials: (
					await database.query(
						`SELECT ${projection} FROM public."allauthProjectBackendCredential" WHERE "projectId"=$1 ORDER BY "createdAt",id`,
						[projectId],
					)
				).rows,
			};
		},
		async create(projectId: string, actorId: string, raw: unknown) {
			const input = backendCredentialInput.parse(raw);
			const id = randomUUID();
			const key = `aabk_${id}_${randomBytes(32).toString("base64url")}`;
			const credential = (
				await database.query(
					`INSERT INTO public."allauthProjectBackendCredential" (id,"projectId",name,scope,"keyHash","expiresAt","createdBy") VALUES ($1,$2,$3,$4,$5,NOW()+$6*INTERVAL '1 day',$7) RETURNING ${projection}`,
					[
						id,
						projectId,
						input.name,
						input.scope,
						hash(key),
						input.expiresInDays,
						actorId,
					],
				)
			).rows[0];
			return { credential, key };
		},
		async revoke(projectId: string, id: string) {
			z.uuid().parse(id);
			const result = await database.query(
				`UPDATE public."allauthProjectBackendCredential" SET "revokedAt"=COALESCE("revokedAt",NOW()) WHERE id=$1 AND "projectId"=$2 RETURNING ${projection}`,
				[id, projectId],
			);
			if (!result.rows[0]) throw httpError("NOT_FOUND");
			return { credential: result.rows[0] };
		},
		async authorize(projectId: string, headers: Headers) {
			await authorize(projectId, headers, "directory:read");
		},
		authorizeManaged(projectId: string, headers: Headers) {
			return authorize(projectId, headers, "organizations:manage");
		},
	};

	async function authorize(
		projectId: string,
		headers: Headers,
		scope: z.infer<typeof backendCredentialScope>,
	) {
		const key = headers.get("allauth-backend-key") || "";
		if (
			!/^aabk_[a-f0-9-]{36}_[A-Za-z0-9_-]{43}$/.test(key) ||
			headers.has("authorization")
		)
			throw httpError("UNAUTHORIZED", {
				message: "A scoped backend credential is required.",
			});
		const result = await database.query(
			'SELECT id FROM public."allauthProjectBackendCredential" WHERE "projectId"=$1 AND "keyHash"=$2 AND scope=$3 AND "revokedAt" IS NULL AND "expiresAt">NOW()',
			[projectId, hash(key), scope],
		);
		if (!result.rows[0])
			throw httpError("UNAUTHORIZED", {
				message: "The backend credential is invalid or expired.",
			});
		return String(result.rows[0].id);
	}
}
