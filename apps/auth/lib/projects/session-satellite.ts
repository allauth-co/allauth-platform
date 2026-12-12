import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import * as z from "zod";
import type {
	createProjectEngineStore,
	ProjectSession,
	ProjectUser,
} from "./owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "./owned-project-native-admission";
import { projectOrigin } from "./validation";

type Principal = { session: ProjectSession; user: ProjectUser; token: string };
export type SatelliteBinding = {
	primaryOrigin: string;
	origins: readonly string[];
	proxyVersion: string;
};
const digest = (value: string) =>
	createHash("sha256").update(value).digest("hex");
const hex = z.string().regex(/^[0-9a-f]{64}$/);
const input = z.discriminatedUnion("action", [
	z.strictObject({
		action: z.literal("issue"),
		challenge: hex,
		target: projectOrigin,
	}),
	z.strictObject({ action: z.literal("redeem"), verifier: hex, code: hex }),
]);
const fail = () =>
	Response.json(
		{ message: "Session transfer unavailable." },
		{ status: 403, headers: { "cache-control": "no-store" } },
	);

/** Redeem one origin-bound browser handoff using a signed application proxy. The same session remains authoritative. */
export async function satelliteSession(options: {
	binding: SatelliteBinding;
	request: Request;
	body: unknown;
	ip: string | null;
	store: ReturnType<typeof createProjectEngineStore>;
	active: (client: PoolClient) => Promise<Principal | null>;
	eligible: (token: string, client: PoolClient) => Promise<Principal | null>;
	attach: (headers: Headers, token: string) => void;
}) {
	const { binding, request, store } = options;
	const caller = request.headers.get("allauth-proxy-origin");
	const parsed = input.safeParse(options.body);
	if (
		!parsed.success ||
		!caller ||
		!request.headers.has("allauth-proxy-signature") ||
		request.headers.get("origin") !== caller ||
		!binding.origins.includes(caller) ||
		!binding.primaryOrigin.startsWith("https://")
	)
		return fail();
	const data = parsed.data;
	const issue = data.action === "issue";
	const target = issue ? data.target : caller;
	if (
		(issue && caller !== binding.primaryOrigin) ||
		target === binding.primaryOrigin ||
		!binding.origins.includes(target) ||
		!target.startsWith("https://")
	)
		return fail();
	const challenge = issue ? data.challenge : digest(data.verifier);
	const code = issue ? randomBytes(32).toString("hex") : data.code;
	const id =
		"satellite:" +
		digest(
			JSON.stringify([
				binding.proxyVersion,
				binding.primaryOrigin,
				target,
				challenge,
				code,
			]),
		);
	return store.transaction(async (client) => {
		const limited = await admitOwnedProjectNativeRoute(
			client,
			options.ip,
			"/sdk/satellite/" + data.action,
			{ max: 30, windowMs: 60000 },
		);
		if (limited) return limited;
		const viable = async (principal: Principal | null) =>
			!!principal &&
			!principal.user.isAnonymous &&
			principal.user.emailVerified &&
			!principal.session.impersonatedBy &&
			(await store.lockSession(
				client,
				principal.token,
				principal.user.id,
				false,
			));
		if (issue) {
			const principal = await options.active(client);
			if (!principal || !(await viable(principal))) return fail();
			await client.query(
				`DELETE FROM verification WHERE identifier LIKE 'satellite:%' AND "expiresAt"<=clock_timestamp()`,
			);
			await client.query(
				`INSERT INTO verification(id,identifier,value,"expiresAt") VALUES($1,$2,$3,clock_timestamp()+interval '45 seconds')`,
				[randomUUID(), id, principal.session.id],
			);
			return Response.json(
				{ code },
				{ headers: { "cache-control": "no-store" } },
			);
		}
		if (await options.active(client)) return fail();
		const claim = await client.query<{ token: string }>(
			`WITH used AS (DELETE FROM verification WHERE identifier=$1 RETURNING value,"expiresAt")
			SELECT s.token FROM used JOIN session s ON s.id=used.value WHERE used."expiresAt">clock_timestamp() AND s."expiresAt">clock_timestamp() AND s."impersonatedBy" IS NULL`,
			[id],
		);
		const token = claim.rows[0]?.token;
		if (
			!token ||
			claim.rowCount !== 1 ||
			!(await viable(await options.eligible(token, client)))
		)
			return fail();
		const headers = new Headers({ "cache-control": "no-store" });
		options.attach(headers, token);
		return Response.json({ accepted: true }, { headers });
	});
}
