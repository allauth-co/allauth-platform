import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readAuthEngineInventory } from "../../scripts/auth-engine-inventory.mjs";
import { defaultAuthPolicy } from "../auth-policy/policy";
import type { AuthEnvironment } from "../configuration";
import type { ControlPrincipal } from "../control/types";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import { platformWorkspaceId } from "../workspaces/types";
import { emptyApplicationRealm } from "./empty-application-realm";
import { createOwnedProjectRuntimeCandidate } from "./owned-project-runtime-factory";
import { projectEngineWriterConnectionOptions } from "./project-engine-writer-lease";
import { projectRegistryPool, provisionProject } from "./registry";
import { checkedProjectSchema } from "./validation";

const fixturePath = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
describe.skipIf(!existsSync(fixturePath))(
	"transactional native project provisioning audit",
	() => {
		const actorId = `fixture-provision-${randomUUID()}`;
		const trigger = `fixture_provision_${randomUUID().replaceAll("-", "")}`;
		const principal: ControlPrincipal = {
			user: {
				id: actorId,
				name: "Provisioning fixture",
				email: `${actorId}@fixture.example`,
				emailVerified: true,
				role: "admin",
			},
			session: { id: randomUUID(), userId: actorId },
		};
		const authority = { workspaceId: platformWorkspaceId, principal };
		let environment: AuthEnvironment;
		let administrator: Pool;
		let created = false;
		const name = `allauth_workspace_${randomUUID().replaceAll("-", "")}`;
		const appRoot = fileURLToPath(new URL("../..", import.meta.url));
		const execute = promisify(execFile);
		async function migrate(databaseURL: string) {
			await execute(process.execPath, ["scripts/database.mjs", "migrate"], {
				cwd: appRoot,
				env: {
					...process.env,
					DATABASE_URL: databaseURL,
					ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
				},
			});
		}
		beforeAll(async () => {
			const fixture: { container: string; DATABASE_URL: string } = JSON.parse(
				readFileSync(fixturePath, "utf8"),
			);
			const url = new URL(fixture.DATABASE_URL);
			if (
				fixture.container !== "allauth-production-test-20261007" ||
				url.hostname !== "127.0.0.1" ||
				url.port !== "55445"
			)
				throw new Error(
					"Project audit tests require the isolated local AllAuth fixture.",
				);
			administrator = new Pool({ connectionString: url.href, max: 1 });
			await administrator.query(`CREATE DATABASE "${name}"`);
			created = true;
			url.pathname = `/${name}`;
			await migrate(url.href);
			environment = {
				ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
				DATABASE_URL: url.href,
				BETTER_AUTH_URL: "https://allauth.fixture.example",
				BETTER_AUTH_SECRET:
					"fixture-provisioning-secret-longer-than-thirty-two",
				SCIM_CREDENTIAL_HASH_SECRET:
					"fixture-provisioning-scim-secret-longer-than-thirty-two",
			};
			vi.spyOn(process, "cwd").mockReturnValue(
				fileURLToPath(new URL("../..", import.meta.url)),
			);
			const pool = projectRegistryPool(environment);
			await pool.query(
				'INSERT INTO public."user" (id,name,email,"emailVerified",role) VALUES ($1,$2,$3,true,\'admin\')',
				[actorId, principal.user.name, principal.user.email],
			);
			await pool.query(
				'INSERT INTO public.session (id,"userId",token,"expiresAt","updatedAt") VALUES ($1,$2,$3,NOW()+INTERVAL \'1 hour\',NOW())',
				[principal.session.id, actorId, randomUUID()],
			);
			await pool.query(
				`CREATE FUNCTION public."${trigger}"() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.type='project.created' AND NEW."actorId"='${actorId}' AND current_setting('allauth_fixture.reject_audit',true)='yes' THEN RAISE EXCEPTION 'fixture forced audit failure' USING DETAIL=NEW."targetId"; END IF; RETURN NEW; END; $$`,
			);
			await pool.query(
				`CREATE TRIGGER "${trigger}" BEFORE INSERT ON public."allauthEvent" FOR EACH ROW EXECUTE FUNCTION public."${trigger}"()`,
			);
		});
		afterAll(async () => {
			if (environment) await projectRegistryPool(environment).end();
			try {
				if (created) await dropClosedFixtureDatabase(administrator, name);
			} finally {
				await administrator?.end();
			}
			vi.restoreAllMocks();
		});
		/** @see ../../AUTHENTICATION_POLICY.md */
		it("rolls back the registry row, schema and legacy audit if the immutable event cannot be saved", async () => {
			const pool = projectRegistryPool(environment);
			await pool.query("SET allauth_fixture.reject_audit='yes'");
			let failure: unknown;
			try {
				await provisionProject(
					{
						name: "Fixture Failed Project",
						slug: `failed-${randomUUID().slice(0, 8)}`,
						primaryOrigin: "https://app.fixture.example",
						origins: [],
					},
					{ clientId: "fixture-client", clientSecret: "fixture-client-secret" },
					actorId,
					environment,
					authority,
				);
			} catch (error) {
				failure = error;
			}
			expect(failure).toBeTruthy();
			const error = failure as { message: string; detail: string };
			expect(error.message).toBe("fixture forced audit failure");
			const schema = checkedProjectSchema(
				`allauth_project_${error.detail.replaceAll("-", "")}`,
			);
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthProject" WHERE id=$1',
						[error.detail],
					)
				).rows,
			).toHaveLength(0);
			expect(
				(
					await pool.query(
						"SELECT nspname FROM pg_namespace WHERE nspname=$1",
						[schema],
					)
				).rows,
			).toHaveLength(0);
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthAudit" WHERE "actorId"=$1',
						[actorId],
					)
				).rows,
			).toHaveLength(0);
		});
		it("commits exactly one project-created event and legacy audit with the registry row", async () => {
			const pool = projectRegistryPool(environment);
			await pool.query("RESET allauth_fixture.reject_audit");
			const project = await provisionProject(
				{
					name: "Fixture Audited Project",
					slug: `audited-${randomUUID().slice(0, 8)}`,
					primaryOrigin: "https://app.fixture.example",
					origins: [],
					environment: "production",
				},
				{ clientId: "fixture-client", clientSecret: "fixture-client-secret" },
				actorId,
				environment,
				authority,
			);
			expect(
				(await readAuthEngineInventory(pool, {})).allWritersOnAllAuth,
			).toBe(true);
			expect(project).toMatchObject({
				projectEngineFenced: true,
				projectEngineNativeFromCreation: true,
			});
			expect(
				(
					await pool.query(
						'SELECT writer,revision FROM public."allauthProjectEngineWriter" WHERE "projectId"=$1',
						[project.id],
					)
				).rows,
			).toEqual([{ writer: "allauth", revision: 1 }]);
			await expect(
				pool.query(
					'UPDATE public."allauthProject" SET "projectEngineNativeFromCreation"=false WHERE id=$1',
					[project.id],
				),
			).rejects.toMatchObject({ code: "AU001" });
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthEvent" WHERE type=\'project.created\' AND "actorId"=$1 AND "targetId"=$2',
						[actorId, project.id],
					)
				).rows,
			).toHaveLength(1);
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthAudit" WHERE action=\'project.created\' AND "actorId"=$1 AND "targetId"=$2',
						[actorId, project.id],
					)
				).rows,
			).toHaveLength(1);
		});
		it("installs registration for fresh and upgraded project realms and preserves grants on retry", async () => {
			const pool = projectRegistryPool(environment);
			await pool.query("RESET allauth_fixture.reject_audit");
			const project = await provisionProject(
				{
					name: "Registration migration",
					slug: `migration-${randomUUID().slice(0, 8)}`,
					primaryOrigin: "https://app.fixture.example",
					origins: [],
					environment: "production",
				},
				undefined,
				actorId,
				environment,
				authority,
			);
			const schema = checkedProjectSchema(project.schemaName);
			const ledger = () =>
				pool.query(
					`SELECT checksum FROM "${schema}"."allauthMigrations" WHERE name='033-registration.sql'`,
				);
			const fresh = await ledger();
			const empty = async () => {
				const client = await pool.connect();
				try {
					return await emptyApplicationRealm(client, project, false);
				} finally {
					client.release();
				}
			};
			expect(await empty()).toBe(true);
			expect(fresh.rows).toEqual([
				{ checksum: expect.stringMatching(/^[0-9a-f]{64}$/) },
			]);
			// Return only this empty disposable realm to its previous migration.
			await pool.query(`
				DROP TABLE "${schema}"."allauthRegistrationAcceptance", "${schema}"."allauthRegistration";
				DELETE FROM "${schema}"."allauthMigrations" WHERE name='033-registration.sql'`);
			await migrate(String(environment.DATABASE_URL));
			expect((await ledger()).rows).toEqual(fresh.rows);
			expect(await empty()).toBe(true);
			await pool.query(
				`INSERT INTO "${schema}"."allauthRegistration" (id,email,status,"expiresAt")
				 VALUES ($1,'pending@example.com','waiting',now()+interval '1 day')`,
				[randomUUID()],
			);
			await migrate(String(environment.DATABASE_URL));
			expect(await empty()).toBe(false);
			expect(
				(
					await pool.query(
						`SELECT status FROM "${schema}"."allauthRegistration"`,
					)
				).rows,
			).toEqual([{ status: "waiting" }]);
			expect(
				(
					await pool.query(
						`SELECT * FROM "${schema}"."allauthRegistrationAcceptance"`,
					)
				).rows,
			).toEqual([]);
		});
		it("serves a new self-hosted project without mail and keeps required verification enforced", async () => {
			const project = await provisionProject(
				{
					name: "Native development",
					slug: `native-${randomUUID().slice(0, 8)}`,
					primaryOrigin: "https://app.fixture.example",
					origins: [],
					environment: "development",
				},
				undefined,
				actorId,
				environment,
				authority,
			);
			const database = new Pool({
				connectionString: String(environment.DATABASE_URL),
				options: `-c search_path=${checkedProjectSchema(project.schemaName)} ${projectEngineWriterConnectionOptions(project.id, { writer: "allauth", revision: 1 })}`,
			});
			try {
				const engine = await createOwnedProjectRuntimeCandidate({
					database,
					project,
					env: environment,
					policy: defaultAuthPolicy,
					platformAuthority: {
						readPrincipal: async () => null,
						verifyBrokerFactor: async () => new Response(null, { status: 403 }),
					},
					transport: { kind: "direct" },
					signingSecret: "test-project-signing-secret-at-least-32-characters",
					credentialHashSecret:
						"test-project-credential-secret-at-least-32-characters",
					trustedIP: () => "192.0.2.1",
					defer: () => {},
				});
				const baseURL = `https://allauth.fixture.example/api/projects/${project.slug}/auth`;
				const config = await engine.dispatch(
					new Request(`${baseURL}/sdk/config`),
				);
				expect(config.status).toBe(200);
				expect(await config.json()).toMatchObject({
					emailPassword: true,
					emailVerificationRequired: true,
				});
				const response = await engine.dispatch(
					new Request(`${baseURL}/sign-up/email`, {
						method: "POST",
						headers: {
							origin: project.primaryOrigin,
							"content-type": "application/json",
						},
						body: JSON.stringify({
							name: "Fixture user",
							email: "fixture@example.test",
							password: "fixture-password-strongest",
						}),
					}),
				);
				expect(response.status).toBe(503);
				expect(
					(await database.query('SELECT id FROM "user"')).rows,
				).toHaveLength(0);
			} finally {
				await database.end();
			}
		});

		it("preserves a recorded issuer rollback when the self-host migration restarts", async () => {
			const pool = projectRegistryPool(environment);
			expect(
				(
					await pool.query(
						'SELECT writer,revision FROM public."allauthPlatformIssuerWriter"',
					)
				).rows,
			).toEqual([{ writer: "allauth", revision: 1 }]);
			await pool.query(
				"SELECT public.allauth_switch_platform_issuer_writer('allauth',1,'legacy')",
			);
			await migrate(String(environment.DATABASE_URL));
			expect(
				(
					await pool.query(
						'SELECT writer,revision FROM public."allauthPlatformIssuerWriter"',
					)
				).rows,
			).toEqual([{ writer: "legacy", revision: 2 }]);
		});
	},
);
