import { createHmac, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { createOwnedProjectEngine } from "../projects/owned-project-engine";
import { createProjectEngineStore } from "../projects/owned-project-engine-store";
import { checkDomain } from "./domain";
import type { DomainProof } from "./policy";
import { administration } from "./policy";
import { administer } from "./store";

const connection = process.env.ALLAUTH_BACKEND_TEST_DATABASE_URL;
const fresh = () => "allauth_project_" + randomUUID().replaceAll("-", "");
const schema = fresh(),
	other = fresh();
const origin = "https://organization.example.test";
const signingSecret = "disposable-organization-test-signing-secret";
const organizationId = "one";
const domain = "corp.example";
const accept = { action: "accept", organizationId },
	request = { action: "request", organizationId },
	discover = { action: "discover" };
const offer = {
	mode: "invitation",
	name: "First",
	organizationId,
	pending: false,
};
const noOffers = { offers: [] };

describe.skipIf(!connection)(
	"organization enrollment with locked project browser sessions",
	() => {
		let pool: Pool;
		let capacity: number | null;
		const store = (realm = schema) => createProjectEngineStore(pool, realm);
		const execute = (sql: string) => store().transaction((db) => db.query(sql));
		const admin = (raw: unknown) =>
			store().transaction((db) => administer(db, administration.parse(raw)));
		const enable = (mode: string) =>
			admin({ action: "domain", organizationId, domain, mode });
		function invoke(
			raw: object,
			user = "applicant",
			extra: Record<string, string> = {},
			route = "enrollment",
			realm = schema,
		) {
			const engine = createOwnedProjectEngine({
				database: pool,
				project: { schemaName: realm, slug: "organization-test" },
				baseURL: origin,
				basePath: "/api/auth",
				trustedOrigins: [],
				signingSecret,
				policy: defaultAuthPolicy,
				trustedIP: () => "192.0.2.28",
				organization: { membershipLimit: async () => capacity },
			});
			const signature = createHmac("sha256", signingSecret)
				.update(user)
				.digest("base64");
			const cookie =
				"__Secure-allauth_project_organization-test.session_token=" +
				encodeURIComponent(user + "." + signature);
			return engine.dispatch(
				new Request(origin + "/api/auth/organization/" + route, {
					method: "POST",
					headers: {
						cookie,
						origin,
						"content-type": "application/json",
						...extra,
					},
					body: JSON.stringify(raw),
				}),
			);
		}
		async function queue() {
			const result = await invoke({ action: "queue", organizationId }, "owner");
			expect(result.status).toBe(200);
			return (
				(await result.json()) as { requests: { id: string; email: string }[] }
			).requests;
		}
		async function review(decision: string = "approve") {
			const requests = await queue();
			expect(requests).toHaveLength(1);
			return {
				action: "review",
				organizationId,
				decision,
				requestId: requests[0]!.id,
			};
		}
		beforeAll(async () => {
			const url = new URL(connection!);
			if (
				url.hostname !== "127.0.0.1" ||
				!["55583/allauth_test", "58554/allauth_machine_test"].includes(
					url.port + url.pathname,
				)
			)
				throw new Error("A disposable local test database is required.");
			pool = new Pool({ connectionString: connection, max: 5 });
			for (const selected of [schema, other]) {
				await pool.query(`CREATE SCHEMA "${selected}"`);
				await store(selected).transaction(async (db) => {
					for (const migration of [
						"001-initial-auth",
						"002-control-plane",
						"005-free-plugins",
						"026-managed-organizations",
						"036-organization-enrollment",
						"051-enrollment-proofs",
					]) {
						await db.query(
							readFileSync(
								new URL(
									"../../migrations/" + migration + ".sql",
									import.meta.url,
								),
								"utf8",
							),
						);
					}
				});
			}
		});
		beforeEach(async () => {
			capacity = 5;
			for (const selected of [schema, other])
				await store(selected).transaction((db) =>
					db.query(`
      DELETE FROM "allauthManagedOrganization"; DELETE FROM "organization"; DELETE FROM "user"; DELETE FROM "allauthOrganizationRoleSet";
      DELETE FROM "allauthEvent"; DELETE FROM "rateLimit"; DELETE FROM "allauthSecurityRule";
      INSERT INTO "user"(id,name,email,"emailVerified") VALUES ('owner','Owner','owner@admin.example',true),
      ('applicant','Applicant','person@corp.example',true),('viewer','Viewer','viewer@corp.example',true);
      INSERT INTO "session"(id,token,"userId","expiresAt","updatedAt") SELECT id,id,id,clock_timestamp()+interval '1 day',now() FROM "user";
      INSERT INTO "organization"(id,name,slug,"createdAt") VALUES ('one','First','first',now()),('two','Second','second',now());
      INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ('m1','one','owner','owner',now()),('m2','one','viewer','member',now()),('m3','two','viewer','member',now());
      INSERT INTO "ssoProvider"(id,"providerId",issuer,"userId","organizationId",domain,"domainVerified") VALUES ('p','sso','https://corp.example','owner','one','Corp.Example, other.example',TRUE);
    `),
				);
		});
		afterAll(async () => {
			if (!pool) return;
			for (const selected of [schema, other])
				await pool.query(`DROP SCHEMA IF EXISTS "${selected}" CASCADE`);
			await pool.end();
		});

		it("requires a current exact DNS challenge, reviewer and separate opt-in without SSO", async () => {
			await execute(
				`DELETE FROM "ssoProvider"; UPDATE "user" SET email='owner@corp.example' WHERE id='owner'`,
			);
			const create = { action: "requestDomain", organizationId };
			expect((await invoke(create, "viewer")).status).toBe(403);
			expect(
				(await invoke({ ...create, domain: "other.example" }, "owner")).status,
			).toBe(400);
			const proof = (await (
				await invoke(create, "owner")
			).json()) as DomainProof;
			expect(proof).toMatchObject({
				verified: false,
				domain,
				hostname: "_allauth-organization.corp.example",
			});
			expect(await (await invoke(create, "owner")).json()).toEqual(proof);
			const decision = { action: "checkDomain", organizationId, id: proof.id };
			await expect(admin(decision)).rejects.toMatchObject({ statusCode: 409 });
			await expect(
				checkDomain(proof, async () => [["wrong"]]),
			).rejects.toMatchObject({ statusCode: 409 });
			await checkDomain(proof, async (name) => {
				expect(name).toBe(proof.hostname + ".");
				return [[proof.challenge.slice(0, 12), proof.challenge.slice(12)]];
			});
			const check = (challenge: string) =>
				store().transaction((db) =>
					administer(db, administration.parse(decision), challenge),
				);
			await expect(check("stale")).rejects.toMatchObject({ statusCode: 409 });
			await check(proof.challenge);
			await expect(check(proof.challenge)).rejects.toMatchObject({
				statusCode: 409,
			});
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			await enable("suggestion");
			expect((await invoke(request)).status).toBe(200);
			expect(await queue()).toHaveLength(1);
			await execute('UPDATE "allauthEnrollmentProof" SET "expiresAt"=now()');
			expect(await queue()).toHaveLength(0);
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			const replacement = (await (
				await invoke(create, "owner")
			).json()) as DomainProof;
			expect(replacement.challenge).not.toBe(proof.challenge);
			await admin({
				action: "removeDomain",
				organizationId,
				id: replacement.id,
			});
			await expect(check(proof.challenge)).rejects.toMatchObject({
				statusCode: 409,
			});
		});

		it("needs explicit opt-in and a current exact organization proof, isolated per realm", async () => {
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			await expect(
				admin({
					action: "domain",
					organizationId: "two",
					domain,
					mode: "suggestion",
				}),
			).rejects.toMatchObject({ statusCode: 409 });
			await expect(
				admin({
					action: "domain",
					organizationId,
					domain: "test.corp.example",
					mode: "invitation",
				}),
			).rejects.toMatchObject({ statusCode: 409 });
			await enable("invitation");
			expect(await (await invoke(discover)).json()).toEqual({
				offers: [offer],
			});
			expect(
				await (
					await invoke(discover, "applicant", {}, "enrollment", other)
				).json(),
			).toEqual(noOffers);
			await execute(
				`UPDATE "user" SET email='person@dept.corp.example' WHERE id='applicant'`,
			);
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			expect((await invoke(accept)).status).toBe(403);
			await execute(
				`UPDATE "user" SET email='person@corp.example' WHERE id='applicant'; UPDATE "ssoProvider" SET "domainVerified"=false`,
			);
			await expect(enable("invitation")).rejects.toMatchObject({
				statusCode: 409,
			});
			await execute('UPDATE "ssoProvider" SET "domainVerified"=true');
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
		});

		it("requires ordinary, verified browser sessions and denies extra fields", async () => {
			await enable("invitation");
			expect((await invoke(accept, "applicant", { cookie: "" })).status).toBe(
				401,
			);
			expect(
				(await invoke(accept, "applicant", { origin: "https://other.example" }))
					.status,
			).toBe(403);
			expect(
				(await invoke(accept, "applicant", { "allauth-backend-key": "test" }))
					.status,
			).toBe(403);
			expect((await invoke({ ...accept, role: "owner" })).status).toBe(400);
			for (const flag of [
				'"isAnonymous"=true',
				'"emailVerified"=false',
				'"directoryManaged"=true',
				'"directoryDisabled"=true',
				"banned=true",
			]) {
				await execute(`UPDATE "user" SET ${flag} WHERE id='applicant'`);
				expect([401, 403]).toContain((await invoke(accept)).status);
				await execute(
					`UPDATE "user" SET "isAnonymous"=false,"emailVerified"=true,"directoryManaged"=false,"directoryDisabled"=false,banned=false WHERE id='applicant'`,
				);
			}
			await execute(
				`UPDATE "session" SET "impersonatedBy"='owner' WHERE id='applicant'`,
			);
			expect((await invoke(accept)).status).toBe(401);
		});

		it("respects declining a domain invitation and denies stale acceptance", async () => {
			await enable("invitation");
			expect((await invoke({ action: "decline", organizationId })).status).toBe(
				200,
			);
			expect((await invoke(accept)).status).toBe(403);
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
		});
		it("locks the member budget and suppresses removed members across opt-in changes", async () => {
			await enable("invitation");
			capacity = 2;
			expect((await invoke(accept)).status).toBe(403);
			capacity = null;
			const attempts = await Promise.all([invoke(accept), invoke(accept)]);
			expect(attempts.map((response) => response.status).sort()).toEqual([
				200, 403,
			]);
			const { member } = (await attempts
				.find((response) => response.ok)!
				.json()) as { member: { id: string; role: string } };
			expect(member.role).toBe("member");
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			await enable("off");
			const removed = await invoke(
				{ organizationId, memberIdOrEmail: member.id },
				"owner",
				{},
				"remove-member",
			);
			expect(removed.status).toBe(200);
			await enable("invitation");
			expect((await invoke(accept)).status).toBe(403);
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
		});

		it("rechecks the applicant's email, security rules and quota during review and prevents replay", async () => {
			await enable("suggestion");
			expect((await invoke(accept)).status).toBe(403);
			expect((await invoke(request)).status).toBe(200);
			expect((await invoke(request)).status).toBe(200);
			expect(
				(await invoke({ action: "queue", organizationId }, "viewer")).status,
			).toBe(403);
			const old = await review();
			expect((await invoke(old, "viewer")).status).toBe(403);
			expect(
				(await invoke({ ...old, organizationId: "two" }, "owner")).status,
			).toBe(403);
			await execute(
				`UPDATE "user" SET email='new@corp.example' WHERE id='applicant'; UPDATE "user" SET email='person@corp.example' WHERE id='applicant'`,
			);
			expect((await invoke(old, "owner")).status).toBe(404);
			await invoke(request);
			const current = await review();
			await execute(
				`INSERT INTO "allauthSecurityRule"(id,type,value,reason) VALUES ('deny','email-domain','corp.example','test')`,
			);
			expect((await invoke(current, "owner")).status).toBe(403);
			await execute('DELETE FROM "allauthSecurityRule"');
			capacity = 2;
			expect((await invoke(current, "owner")).status).toBe(403);
			capacity = 3;
			const response = await invoke(current, "owner");
			expect(await response.json()).toMatchObject({
				member: { userId: "applicant", role: "member" },
			});
			expect((await invoke(current, "owner")).status).toBe(404);
			expect(await queue()).toEqual([]);
			const events = await execute(
				`SELECT * FROM "allauthEvent" WHERE type='organization.request.approved'`,
			);
			expect(events.rows).toMatchObject([
				{ actorId: "owner", userId: "applicant", organizationId },
			]);
			expect(JSON.stringify(events.rows)).not.toContain("person@corp.example");
		});

		it("withdraws, expires, cancels stale requests, and enforces a rejection", async () => {
			await enable("suggestion");
			await invoke(request);
			const initial = await review();
			expect(
				(await invoke({ action: "withdraw", organizationId })).status,
			).toBe(200);
			expect((await invoke(initial, "owner")).status).toBe(404);
			await invoke(request);
			const stale = await review();
			await execute(
				`UPDATE "allauthOrganizationRequest" SET "createdAt"=now()-interval '31 days'`,
			);
			expect((await invoke(stale, "owner")).status).toBe(404);
			await invoke(request);
			await enable("off");
			await enable("suggestion");
			expect(await queue()).toEqual([]);
			await invoke(request);
			expect((await invoke(await review("reject"), "owner")).status).toBe(200);
			expect((await invoke(request)).status).toBe(403);
			await enable("invitation");
			expect((await invoke(accept)).status).toBe(403);
		});

		it("excludes managed organizations, directory ownership and competing invitations", async () => {
			await enable("invitation");
			await execute(
				`INSERT INTO "invitation"(id,"organizationId",email,role,status,"inviterId","expiresAt") VALUES ('pending','one','person@corp.example','admin','pending','owner',now()+interval '1 day')`,
			);
			expect((await invoke(accept)).status).toBe(403);
			await execute(
				`DELETE FROM "invitation"; INSERT INTO "allauthDirectory"(id,"providerId","organizationId","connectionId","createdAt") VALUES ('dir','sso','one','test',now())`,
			);
			expect(await (await invoke(discover)).json()).toEqual(noOffers);
			expect((await invoke(accept)).status).toBe(403);
			await expect(enable("suggestion")).rejects.toMatchObject({
				statusCode: 409,
			});
			await execute(
				`DELETE FROM "allauthDirectory"; INSERT INTO "allauthManagedOrganization" ("organizationId","externalId","initialOwnerId","joinPolicy") VALUES ('one','external','owner','restricted')`,
			);
			await expect(enable("suggestion")).rejects.toMatchObject({
				statusCode: 404,
			});
			expect((await invoke(accept)).status).toBe(403);
		});

		it("keeps profile secrets out of browser responses and binds project grants to the exact member", async () => {
			const profile = { action: "profile", organizationId };
			await admin({
				action: "metadata",
				organizationId,
				publicMetadata: { badge: "Blue" },
				privateMetadata: { memo: "internal-only" },
			});
			expect(await admin({ action: "read", organizationId })).toMatchObject({
				profile: { privateMetadata: { memo: "internal-only" } },
			});
			expect((await invoke(profile)).status).toBe(403);
			const role = {
				action: "define",
				name: "standard",
				roles: { reader: { "app.reports": ["read"] } },
			};
			await admin(role);
			const grant = {
				action: "grant",
				roleSet: "standard",
				organizationId,
				memberId: "m2",
				role: "reader",
			};
			await expect(admin(grant)).rejects.toMatchObject({ statusCode: 409 });
			const assign = { action: "assign", organizationId, roleSet: role.name };
			await admin(assign);
			await expect(admin({ ...grant, memberId: "m3" })).rejects.toMatchObject({
				statusCode: 404,
			});
			await expect(admin({ ...grant, roleSet: "stale" })).rejects.toMatchObject(
				{ statusCode: 409 },
			);
			await admin(grant);
			expect(
				await admin({
					action: "read",
					organizationId,
					memberIds: ["m2", "m3"],
				}),
			).toMatchObject({ grants: [{ memberId: "m2", role: "reader" }] });
			expect(await (await invoke(profile, "viewer")).json()).toEqual({
				applicationRole: "reader",
				roleSet: role.name,
				publicMetadata: { badge: "Blue" },
			});
			async function check(permissions: Record<string, string[]>, org = "one") {
				const result = await invoke(
					{ organizationId: org, permissions },
					"viewer",
					{},
					"has-permission",
				);
				return ((await result.json()) as { success: boolean }).success;
			}
			expect(await check(role.roles.reader)).toBe(true);
			expect(await check(role.roles.reader, "two")).toBe(false);
			expect(await check({ ...role.roles.reader, ac: ["read"] })).toBe(false);
			expect(await check({ organization: ["delete"] })).toBe(false);
			await admin({ ...role, roles: { reviewer: role.roles.reader } });
			await admin(role);
			expect(await check(role.roles.reader)).toBe(false);
			await admin(grant);
			await admin({ ...assign, roleSet: null });
			await admin(assign);
			expect(await check(role.roles.reader)).toBe(false);
			await admin(grant);
			await execute(
				`DELETE FROM "member" WHERE id='m2'; INSERT INTO "member"(id,"organizationId","userId",role,"createdAt") VALUES ('m4','one','viewer','member',now())`,
			);
			expect(await check(role.roles.reader)).toBe(false);
		});
	},
);
