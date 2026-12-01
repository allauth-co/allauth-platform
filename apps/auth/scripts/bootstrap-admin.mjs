import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { loadEnvFile } from "node:process";
import { Pool } from "pg";

if (existsSync(".env.local")) loadEnvFile(".env.local");
const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
	throw new Error("ADMIN_EMAIL must identify an existing verified account.");
if (!process.env.DATABASE_URL)
	throw new Error("DATABASE_URL is required for administrator bootstrap.");

const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
const client = await pool.connect();
try {
	await client.query("BEGIN");
	const {
		rows: [user],
	} = await client.query(
		'SELECT id,role,"emailVerified",banned,"directoryDisabled" FROM public."user" WHERE email=$1 FOR UPDATE',
		[email],
	);
	if (!user)
		throw new Error(
			"The administrator account does not exist. Create and verify it before running bootstrap.",
		);
	if (!user.emailVerified || user.banned || user.directoryDisabled)
		throw new Error(
			"Administrator bootstrap requires a verified, active account.",
		);
	const roles = new Set(
		(user.role ?? "")
			.split(",")
			.map((role) => role.trim())
			.filter(Boolean),
	);
	const changed = !roles.has("admin");
	if (changed) {
		roles.add("admin");
		await client.query(
			'UPDATE public."user" SET role=$2,"updatedAt"=statement_timestamp() WHERE id=$1',
			[user.id, [...roles].join(",")],
		);
		await client.query(
			'DELETE FROM public."oauthAccessToken" WHERE "userId"=$1',
			[user.id],
		);
		await client.query(
			'DELETE FROM public."oauthRefreshToken" WHERE "userId"=$1',
			[user.id],
		);
		await client.query('DELETE FROM public.session WHERE "userId"=$1', [
			user.id,
		]);
		const action = "administrator.bootstrapped";
		const actor = "operator-bootstrap";
		await client.query(
			'INSERT INTO public."allauthAudit" (id,"actorId",action,"targetId","createdAt") VALUES ($1,$2,$3,$4,statement_timestamp())',
			[randomUUID(), actor, action, user.id],
		);
		await client.query(
			`INSERT INTO public."allauthEvent" (id,"actorId",type,"targetId",outcome,"createdAt") VALUES ($1,$2,$3,$4,'success',statement_timestamp())`,
			[randomUUID(), actor, action, user.id],
		);
	}
	await client.query("COMMIT");
	console.log(
		changed
			? "Verified account promoted. Sign in again to start an administrator session."
			: "Verified account already has administrator access; no changes made.",
	);
} catch (error) {
	await client.query("ROLLBACK");
	throw error;
} finally {
	client.release();
	await pool.end();
}
