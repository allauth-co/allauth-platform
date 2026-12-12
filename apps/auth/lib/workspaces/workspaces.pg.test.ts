import { randomUUID } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { oauthProvider } from "@better-auth/oauth-provider";
import { symmetricEncrypt } from "better-auth/crypto";
import { admin, jwt } from "better-auth/plugins";
import { getTestInstance } from "better-auth/test";
import type { JSONWebKeySet } from "jose";
import { createLocalJWKSet, jwtVerify } from "jose";
import { Kysely, PostgresDialect } from "kysely";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { GET as discovery } from "../../app/.well-known/openid-configuration/route";
import {
	DELETE as deleteConsoleApplication,
	PATCH as updateConsoleApplication,
} from "../../app/api/admin/applications/[clientId]/route";
import {
	GET as consoleApplications,
	POST as createConsoleApplication,
} from "../../app/api/admin/applications/route";
import { GET as platformWorkspacesGET } from "../../app/api/admin/platform/workspaces/route";
import { POST as issueBackendCredential } from "../../app/api/admin/projects/[slug]/backend-credentials/route";
import { GET as manageTemplates } from "../../app/api/admin/projects/[slug]/jwt-templates/route";
import {
	GET as registrationList,
	POST as registrationReview,
} from "../../app/api/admin/projects/[slug]/registration/route";
import { POST as projectPOST } from "../../app/api/admin/projects/route";
import { GET as consoleUser } from "../../app/api/admin/users/[userId]/route";
import { GET as consoleUsers } from "../../app/api/admin/users/route";
import { GET as tenantHTTP } from "../../app/api/projects/[slug]/auth/[...all]/route";
import { GET as templateKeys } from "../../app/api/projects/[slug]/jwt-templates/[projectId]/jwks/route";
import {
	GET as previewApplication,
	DELETE as removeApplication,
} from "../../app/api/workspaces/[workspaceId]/applications/[applicationId]/route";
import { POST as workspacePOST } from "../../app/api/workspaces/route";
import { GET as workspaceSlugGET } from "../../app/api/workspaces/slug/route";
import { createAllAuthProxy } from "../../sdk/next";
import { signProxyRequest } from "../../sdk/proxy-transport";
import type { AuthEngine } from "../auth-engine";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { authConfigurationRoute } from "../auth-policy/route";
import { authPolicyRepository } from "../auth-policy/storage";
import { clerkCompatiblePasswords } from "../clerk-password";
import type { AuthEnvironment } from "../configuration";
import type { ControlDatabase, ControlPrincipal } from "../control/types";
import { closePlatformIssuerRuntime } from "../platform-issuer-runtime";
import { backendCredentialRepository } from "../projects/backend-credentials";
import { projectEngineWriterConnectionOptions } from "../projects/project-engine-writer-lease";
import { projectProxySecret } from "../projects/proxy";
import type { Project } from "../projects/registry";
import {
	getProject,
	listAuthorizedProjects,
	projectRegistryPool,
	provisionProject,
} from "../projects/registry";
import {
	closeProjectInstances,
	withProjectAuthEngine,
} from "../projects/runtime";
import { checkedProjectSchema } from "../projects/validation";
import { dropClosedFixtureDatabase } from "../testing/postgres-fixture";
import {
	previewApplicationRemoval,
	removeUnusedApplication,
} from "./application-removal";
import {
	assertWorkspaceAccountDeletion,
	projectAdministrator,
	requireWorkspaceActor,
	requireWorkspacePrincipal,
} from "./authorization";
import { createWorkspaceBroker, updateProjectBrokerRedirects } from "./broker";
import type { PlatformWorkspaceDirectoryPage } from "./platform-directory";
import {
	acceptWorkspaceInvitation,
	cancelWorkspaceInvitation,
	changeWorkspaceMember,
	createWorkspace,
	deleteWorkspace,
	getWorkspace,
	inviteWorkspaceMember,
	listWorkspaceInvitations,
	listWorkspaces,
	resendWorkspaceInvitation,
	workspaceSlugAvailability,
} from "./repository";
import { platformWorkspaceId, workspaceLimits } from "./types";

const fixturePath = new URL(
	"../../../../.secrets/local-postgres.json",
	import.meta.url,
);
describe.skipIf(!existsSync(fixturePath))(
	"real PostgreSQL client console workspaces",
	() => {
		const databaseName = `allauth_workspace_${randomUUID().replaceAll("-", "")}`;
		let administratorPool: Pool;
		let env: AuthEnvironment;
		let database: ControlDatabase;
		let native: Awaited<ReturnType<typeof setupNative>>;
		interface Actor {
			principal: ControlPrincipal;
			headers: Headers;
		}
		let alice: Actor;
		let bob: Actor;
		let carol: Actor;
		let global: Actor;
		let aliceWorkspace: string;
		let bobWorkspace: string;
		let productionSlug: string;
		let routeWorkspaceId: string;

		async function setupNative() {
			return getTestInstance(
				{
					baseURL: "http://localhost:3000",
					secret: String(env.BETTER_AUTH_SECRET),
					database: { db: database, type: "postgres", transaction: true },
					logger: { disabled: true },
					emailAndPassword: { enabled: true },
					user: {
						additionalFields: {
							directoryDisabled: { type: "boolean", required: false },
							isAnonymous: { type: "boolean", required: false },
						},
					},
					plugins: [
						admin(),
						jwt(),
						oauthProvider({
							loginPage: "/sign-in",
							consentPage: "/consent",
							scopes: ["openid", "profile", "email"],
							grantTypes: ["authorization_code"],
							clientReference: () => "allauth:platform",
							clientPrivileges: () => false,
						}),
					],
				},
				{ disableTestUser: true },
			);
		}
		async function seedTenantUser(
			project: Project,
			email: string,
			role: string,
			password?: string,
		) {
			const {
				rows: [writer],
			} = await projectRegistryPool(env).query(
				'SELECT writer,revision FROM public."allauthProjectEngineWriter" WHERE "projectId"=$1',
				[project.id],
			);
			const pool = new Pool({
				connectionString: String(env.DATABASE_URL),
				max: 1,
				options: `-c search_path=${checkedProjectSchema(project.schemaName)} ${projectEngineWriterConnectionOptions(project.id, writer)}`,
			});
			const id = randomUUID();
			try {
				await pool.query(
					'INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"twoFactorEnabled","isAnonymous") VALUES ($1,$2,$2,true,$3,false,false,false)',
					[id, email, role],
				);
				if (password)
					await pool.query(
						'INSERT INTO account (id,"userId","accountId","providerId",password,"updatedAt") VALUES ($1,$2,$2,$3,$4,now())',
						[
							randomUUID(),
							id,
							"credential",
							await clerkCompatiblePasswords.hash(password),
						],
					);
				return { id, email };
			} finally {
				await pool.end();
			}
		}
		function signInTenant(project: Project, email: string, password: string) {
			const proxy = createAllAuthProxy({
				project: project.slug,
				proxySecret: projectProxySecret(project, env),
				allauthURL: String(env.BETTER_AUTH_URL),
				appOrigin: project.primaryOrigin,
				getClientIP: () => "192.0.2.91",
			});
			return proxy(
				new Request(project.primaryOrigin + "/api/allauth/sign-in/email", {
					method: "POST",
					headers: {
						origin: project.primaryOrigin,
						"content-type": "application/json",
					},
					body: JSON.stringify({ email, password }),
				}),
				{ params: Promise.resolve({ all: ["sign-in", "email"] }) },
			);
		}
		function tenantRequest(
			engine: AuthEngine,
			slug: string,
			path: string,
			headers: Headers,
			body?: object,
		) {
			const h = new Headers(headers);
			if (body) h.set("content-type", "application/json");
			return engine.dispatch(
				new Request(`${env.BETTER_AUTH_URL}/api/projects/${slug}/auth${path}`, {
					method: body ? "POST" : "GET",
					headers: h,
					body: body ? JSON.stringify(body) : undefined,
				}),
			);
		}
		async function actor(email: string, role = "user"): Promise<Actor> {
			const result = await native.auth.api.signUpEmail({
				body: {
					email,
					password: "fixture-workspace-password",
					name: email.split("@")[0]!,
				},
			});
			await (await native.auth.$context).adapter.update({
				model: "user",
				where: [{ field: "id", value: result.user.id }],
				update: { emailVerified: true, role },
			});
			const login = await native.auth.api.signInEmail({
				body: { email, password: "fixture-workspace-password" },
				asResponse: true,
			});
			const headers = new Headers({
				cookie: login.headers
					.getSetCookie()
					.map((value) => value.split(";", 1)[0])
					.join("; "),
				origin: "http://localhost:3000",
			});
			const principal = await requireWorkspacePrincipal(headers, env);
			return { principal, headers };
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
					"Only the isolated local AllAuth fixture is permitted.",
				);
			administratorPool = new Pool({
				connectionString: fixture.DATABASE_URL,
				max: 1,
			});
			await administratorPool.query(`CREATE DATABASE "${databaseName}"`);
			url.pathname = `/${databaseName}`;
			env = {
				AUTH_RUNTIME: "node",
				DATABASE_URL: url.toString(),
				BETTER_AUTH_URL: "http://localhost:3000",
				BETTER_AUTH_SECRET: "fixture-workspace-secret-longer-than-thirty-two",
				SCIM_CREDENTIAL_HASH_SECRET:
					"fixture-workspace-scim-secret-longer-than-thirty-two",
				WORKSPACE_MAX_OWNED: "3",
				WORKSPACE_MAX_APPLICATIONS: "1",
				WORKSPACE_MAX_MEMBERS: "5",
				WORKSPACE_MAX_INVITATIONS: "3",
			};
			for (const [key, value] of Object.entries(env))
				vi.stubEnv(key, String(value));
			for (const key of [
				"GOOGLE_CLIENT_ID",
				"GOOGLE_CLIENT_SECRET",
				"GITHUB_CLIENT_ID",
				"GITHUB_CLIENT_SECRET",
				"MICROSOFT_CLIENT_ID",
				"MICROSOFT_CLIENT_SECRET",
				"CLOUDFLARE_ACCOUNT_ID",
				"CLOUDFLARE_EMAIL_API_TOKEN",
				"EMAIL_FROM",
			])
				vi.stubEnv(key, "");
			const pool = projectRegistryPool(env);
			for (const name of readdirSync(
				new URL("../../migrations", import.meta.url),
			)
				.filter((name) => name.endsWith(".sql"))
				.sort())
				await pool.query(
					readFileSync(
						new URL(`../../migrations/${name}`, import.meta.url),
						"utf8",
					),
				);
			database = new Kysely({
				dialect: new PostgresDialect({
					pool: new Pool({
						connectionString: String(env.DATABASE_URL),
						max: 2,
					}),
				}),
			});
			vi.spyOn(process, "cwd").mockReturnValue(
				fileURLToPath(new URL("../..", import.meta.url)),
			);
			native = await setupNative();
			alice = await actor("alice@fixture.example");
			bob = await actor("bob@fixture.example");
			carol = await actor("carol@fixture.example");
			global = await actor("global@fixture.example", "admin");
			vi.stubGlobal(
				"fetch",
				async (input: RequestInfo | URL, init?: RequestInit) => {
					const request =
						input instanceof Request ? input : new Request(input, init);
					const url = new URL(request.url);
					if (url.origin !== String(env.BETTER_AUTH_URL))
						throw new Error("The workspace fixture prohibits external HTTP.");
					const project = /^\/api\/projects\/([^/]+)\/auth\/(.+)$/.exec(
						url.pathname,
					);
					if (project)
						return tenantHTTP(request, {
							params: Promise.resolve({
								slug: project[1]!,
								all: project[2]!.split("/"),
							}),
						});
					return url.pathname === "/.well-known/openid-configuration"
						? discovery(request)
						: native.auth.handler(request);
				},
			);
			aliceWorkspace = (
				await createWorkspace(
					alice.principal,
					{ name: "Alice Workspace", slug: "alice-workspace" },
					env,
				)
			).workspace.id;
			bobWorkspace = (
				await createWorkspace(
					bob.principal,
					{ name: "Bob Workspace", slug: "bob-workspace" },
					env,
				)
			).workspace.id;
		}, 30000);
		afterAll(async () => {
			await closeProjectInstances();
			await closePlatformIssuerRuntime();
			vi.restoreAllMocks();
			if (database) await database.destroy();
			if (env) await projectRegistryPool(env).end();
			if (administratorPool) {
				try {
					await dropClosedFixtureDatabase(administratorPool, databaseName);
				} finally {
					await administratorPool.end();
				}
			}
			vi.unstubAllGlobals();
			vi.unstubAllEnvs();
		});
		it("uses actual verified ordinary root sessions and excludes unrelated/protected workspaces", async () => {
			expect(alice.principal.user.role).toBe("user");
			expect(
				(await listWorkspaces(alice.principal, env)).workspaces.map(
					(row) => row.id,
				),
			).toEqual([aliceWorkspace]);
			expect(
				(await listWorkspaces(global.principal, env)).workspaces.map(
					(row) => row.id,
				),
			).toContain(platformWorkspaceId);
			await expect(
				requireWorkspaceActor(alice.principal, bobWorkspace, env),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				requireWorkspaceActor(alice.principal, platformWorkspaceId, env),
			).rejects.toMatchObject({ statusCode: 403 });
			expect(
				(await getWorkspace(alice.principal, aliceWorkspace, env)).members[0]
					?.userId,
			).toBe(alice.principal.user.id);
		});
		/** @see https://allauth.co/admin/workspaces */
		it("generates unique workspace slugs without requiring a caller-supplied identifier", async () => {
			const first = await createWorkspace(
				global.principal,
				{ name: "Café Studio" },
				env,
			);
			const second = await createWorkspace(
				global.principal,
				{ name: "Café Studio" },
				env,
			);
			expect(first.workspace.slug).toBe("cafe-studio");
			expect(second.workspace.slug).toBe("cafe-studio-2");
			const creators = await Promise.all(
				["slug-one", "slug-two", "slug-three"].map((name) =>
					actor(`${name}@fixture.example`),
				),
			);
			const concurrent = await Promise.all(
				creators.map((creator) =>
					createWorkspace(
						creator.principal,
						{ name: "Concurrent Studio" },
						env,
					),
				),
			);
			expect(
				new Set(concurrent.map((result) => result.workspace.slug)),
			).toEqual(
				new Set([
					"concurrent-studio",
					"concurrent-studio-2",
					"concurrent-studio-3",
				]),
			);
		});
		it("returns a friendly duplicate workspace slug conflict without a partial workspace or membership", async () => {
			await createWorkspace(
				global.principal,
				{ name: "Custom Workspace", slug: "custom-workspace" },
				env,
			);
			await expect(
				createWorkspace(
					global.principal,
					{ name: "Another Workspace", slug: "custom-workspace" },
					env,
				),
			).rejects.toMatchObject({
				statusCode: 409,
				message: "This workspace slug is already in use. Choose another slug.",
			});
			const pool = projectRegistryPool(env);
			expect(
				(
					await pool.query(
						"SELECT id FROM public.\"allauthWorkspace\" WHERE name='Another Workspace'",
					)
				).rows,
			).toHaveLength(0);
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthWorkspaceMember" WHERE "workspaceId" NOT IN (SELECT id FROM public."allauthWorkspace")',
					)
				).rows,
			).toHaveLength(0);
		});
		it("checks availability only for current verified creators and reveals no workspace details", async () => {
			expect(
				await workspaceSlugAvailability(alice.principal, "bob-workspace", env),
			).toEqual({
				slug: "bob-workspace",
				available: false,
				suggestion: "bob-workspace-2",
			});
			expect(
				await workspaceSlugAvailability(alice.principal, "unused-studio", env),
			).toEqual({
				slug: "unused-studio",
				available: true,
				suggestion: "unused-studio",
			});
			await expect(
				workspaceSlugAvailability(
					{
						...alice.principal,
						session: { ...alice.principal.session, id: "revoked-session" },
					},
					"bob-workspace",
					env,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				workspaceSlugAvailability(alice.principal, "bob-workspace", {
					...env,
					WORKSPACE_MAX_OWNED: "1",
				}),
			).rejects.toMatchObject({ statusCode: 409 });
			const request = (query: string, headers: Headers = alice.headers) =>
				new Request(`http://localhost:3000/api/workspaces/slug?${query}`, {
					headers,
				});
			const available = await workspaceSlugGET(request("slug=unused-studio"));
			expect(available.status).toBe(200);
			expect(available.headers.get("cache-control")).toBe("no-store");
			expect(await available.json()).toEqual({
				slug: "unused-studio",
				available: true,
				suggestion: "unused-studio",
			});
			expect(
				(await workspaceSlugGET(request("slug=bob-workspace", new Headers())))
					.status,
			).toBe(401);
			for (const query of [
				"slug=admin",
				"slug=a",
				"slug=first&slug=second",
				"slug=valid-slug&project=tenant",
			])
				expect((await workspaceSlugGET(request(query))).status).toBe(400);
		});
		/** @see https://allauth.co/admin/workspaces?tab=team */
		it("projects a saved platform profile into the same workspace membership even when the caller's principal is stale", async () => {
			const member = await actor("profile-member@fixture.example");
			expect(
				(
					await native.auth.api.updateUser({
						headers: member.headers,
						body: { name: "" },
						asResponse: true,
					})
				).status,
			).toBe(200);
			const workspace = (
				await createWorkspace(
					member.principal,
					{ name: "Profile Workspace", slug: "profile-workspace" },
					env,
				)
			).workspace;
			const before = (await getWorkspace(member.principal, workspace.id, env))
				.members[0]!;
			expect(before).toMatchObject({
				userId: member.principal.user.id,
				name: "",
				email: member.principal.user.email,
			});
			const saved = await native.auth.api.updateUser({
				headers: member.headers,
				body: { name: "Updated workspace member" },
				asResponse: true,
			});
			expect(saved.status).toBe(200);
			expect(await saved.json()).toEqual({ status: true });
			expect(member.principal.user.name).not.toBe("Updated workspace member");
			expect(
				(
					await native.auth.api.getSession({
						headers: member.headers,
						query: { disableCookieCache: true },
					})
				)?.user.name,
			).toBe("Updated workspace member");
			expect(
				(await getWorkspace(member.principal, workspace.id, env)).members,
			).toEqual([{ ...before, name: "Updated workspace member" }]);
			await expect(
				getWorkspace(alice.principal, workspace.id, env),
			).rejects.toMatchObject({ statusCode: 403 });
		});
		/** @see https://allauth.co/admin/workspaces?tab=team */
		it("emails the committed workspace invitation with a distinct acceptance link", async () => {
			const workspace = (
				await createWorkspace(
					global.principal,
					{ name: "Email Workspace", slug: "email-workspace" },
					env,
				)
			).workspace;
			const send = vi.fn(
				async (message: {
					to: string;
					subject: string;
					html: string;
					text: string;
				}) => {
					expect(
						(await getWorkspace(global.principal, workspace.id, env))
							.invitations,
					).toHaveLength(1);
					expect(message).toMatchObject({
						to: "teammate@fixture.example",
						subject: "You're invited to Email Workspace on AllAuth",
					});
					expect(message.text).toContain(
						"http://localhost:3000/accept-workspace-invitation/",
					);
				},
			);
			const result = await inviteWorkspaceMember(
				global.principal,
				workspace.id,
				{ email: "TEAMMATE@fixture.example", role: "admin" },
				{ ...env, EMAIL_FROM: "security@fixture.example", EMAIL: { send } },
			);
			expect(result.delivery.status).toBe("accepted");
			expect(send).toHaveBeenCalledOnce();
			expect(
				(await getWorkspace(global.principal, workspace.id, env)).invitations[0]
					?.emailDelivery,
			).toBe("accepted");
			await expect(
				inviteWorkspaceMember(
					global.principal,
					workspace.id,
					{ email: "teammate@fixture.example" },
					env,
				),
			).rejects.toMatchObject({
				statusCode: 409,
				message:
					"This email already has a pending invitation. Resend it from the team list.",
			});
		});
		/** @see https://allauth.co/admin/workspaces?tab=team */
		it("preserves failed invitations, resends the same link and rechecks permission and expiry", async () => {
			const workspace = (
				await createWorkspace(
					global.principal,
					{ name: "Retry Workspace", slug: "retry-workspace" },
					env,
				)
			).workspace;
			const send = vi
				.fn()
				.mockRejectedValueOnce(new Error("private-provider-response"))
				.mockResolvedValue(undefined);
			const emailEnv = {
				...env,
				EMAIL_FROM: "security@fixture.example",
				EMAIL: { send },
			};
			const created = await inviteWorkspaceMember(
				global.principal,
				workspace.id,
				{ email: "retry@fixture.example" },
				emailEnv,
			);
			expect(created.delivery).toMatchObject({ status: "failed" });
			expect(JSON.stringify(created)).not.toContain(
				"private-provider-response",
			);
			expect(
				(
					await getWorkspace(global.principal, workspace.id, env)
				).invitations.map((row) => row.id),
			).toContain(created.invitation.id);
			expect(
				(await getWorkspace(global.principal, workspace.id, env)).invitations[0]
					?.emailDelivery,
			).toBe("failed");
			await expect(
				resendWorkspaceInvitation(
					bob.principal,
					workspace.id,
					created.invitation.id,
					emailEnv,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			await projectRegistryPool(env).query(
				'UPDATE public."allauthEvent" SET "createdAt"=NOW()-INTERVAL \'61 seconds\' WHERE "targetId"=$1',
				[created.invitation.id],
			);
			const resent = await resendWorkspaceInvitation(
				global.principal,
				workspace.id,
				created.invitation.id,
				emailEnv,
			);
			expect(resent.invitation.id).toBe(created.invitation.id);
			expect(resent.invitation.expiresAt).toEqual(created.invitation.expiresAt);
			expect(resent.delivery.status).toBe("accepted");
			expect(send).toHaveBeenCalledTimes(2);
			expect(send.mock.calls[1]?.[0].text).toContain(
				`/accept-workspace-invitation/${created.invitation.id}`,
			);
			expect(resent.invitation.invitedBy).toBe(created.invitation.invitedBy);
			await expect(
				resendWorkspaceInvitation(
					global.principal,
					workspace.id,
					created.invitation.id,
					emailEnv,
				),
			).rejects.toMatchObject({ statusCode: 429 });
			await projectRegistryPool(env).query(
				'UPDATE public."allauthEvent" SET "createdAt"=NOW()-INTERVAL \'61 seconds\' WHERE "targetId"=$1',
				[created.invitation.id],
			);
			const concurrent = await Promise.allSettled([
				resendWorkspaceInvitation(
					global.principal,
					workspace.id,
					created.invitation.id,
					emailEnv,
				),
				resendWorkspaceInvitation(
					global.principal,
					workspace.id,
					created.invitation.id,
					emailEnv,
				),
			]);
			expect(
				concurrent.filter((attempt) => attempt.status === "fulfilled"),
			).toHaveLength(1);
			expect(
				concurrent.filter((attempt) => attempt.status === "rejected"),
			).toHaveLength(1);
			expect(send).toHaveBeenCalledTimes(3);
			await cancelWorkspaceInvitation(
				global.principal,
				workspace.id,
				created.invitation.id,
				env,
			);
			await expect(
				resendWorkspaceInvitation(
					global.principal,
					workspace.id,
					created.invitation.id,
					emailEnv,
				),
			).rejects.toMatchObject({ statusCode: 404 });
			const expired = await inviteWorkspaceMember(
				global.principal,
				workspace.id,
				{ email: "expired@fixture.example" },
				emailEnv,
			);
			await projectRegistryPool(env).query(
				'UPDATE public."allauthWorkspaceInvitation" SET "expiresAt"=NOW()-INTERVAL \'1 second\' WHERE id=$1',
				[expired.invitation.id],
			);
			await expect(
				resendWorkspaceInvitation(
					global.principal,
					workspace.id,
					expired.invitation.id,
					emailEnv,
				),
			).rejects.toMatchObject({ statusCode: 404 });
		});
		/** @see https://allauth.co/admin/workspaces?tab=team */
		it("preserves the original inviter when a platform administrator resends and denies revoked senders", async () => {
			const workspace = (
				await createWorkspace(
					global.principal,
					{ name: "Sender Workspace", slug: "sender-workspace" },
					env,
				)
			).workspace;
			const send = vi.fn(async (_message: { text: string }) => undefined);
			const emailEnv = {
				...env,
				EMAIL_FROM: "security@fixture.example",
				EMAIL: { send },
			};
			const seat = await inviteWorkspaceMember(
				global.principal,
				workspace.id,
				{ email: alice.principal.user.email, role: "admin" },
				emailEnv,
			);
			await acceptWorkspaceInvitation(alice.principal, seat.invitation.id, env);
			const ownerInvite = await inviteWorkspaceMember(
				global.principal,
				workspace.id,
				{ email: "owner@fixture.example", role: "owner" },
				emailEnv,
			);
			await expect(
				resendWorkspaceInvitation(
					alice.principal,
					workspace.id,
					ownerInvite.invitation.id,
					emailEnv,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			const created = await inviteWorkspaceMember(
				alice.principal,
				workspace.id,
				{ email: "original@fixture.example" },
				emailEnv,
			);
			await projectRegistryPool(env).query(
				'UPDATE public."allauthEvent" SET "createdAt"=NOW()-INTERVAL \'61 seconds\' WHERE "targetId"=$1',
				[created.invitation.id],
			);
			const resent = await resendWorkspaceInvitation(
				global.principal,
				workspace.id,
				created.invitation.id,
				emailEnv,
			);
			expect(resent.invitation.invitedBy).toBe(alice.principal.user.id);
			expect(send.mock.calls.at(-1)?.[0].text).toContain(
				alice.principal.user.email,
			);
			await projectRegistryPool(env).query(
				'UPDATE public."user" SET banned=true WHERE id=$1',
				[alice.principal.user.id],
			);
			try {
				await expect(
					resendWorkspaceInvitation(
						global.principal,
						workspace.id,
						created.invitation.id,
						emailEnv,
					),
				).rejects.toMatchObject({
					statusCode: 403,
					message:
						"This invitation's sender no longer has permission. Cancel it and create a new invitation.",
				});
			} finally {
				await projectRegistryPool(env).query(
					'UPDATE public."user" SET banned=false WHERE id=$1',
					[alice.principal.user.id],
				);
			}
		});
		it("binds invitations to the current verified email, handles expiry and rejects replay", async () => {
			const invitation = (
				await inviteWorkspaceMember(
					alice.principal,
					aliceWorkspace,
					{ email: "CAROL@fixture.example", role: "member" },
					env,
				)
			).invitation;
			expect(
				(await listWorkspaceInvitations(carol.principal, env)).invitations.map(
					(row) => row.id,
				),
			).toContain(invitation.id);
			await expect(
				acceptWorkspaceInvitation(bob.principal, invitation.id, env),
			).rejects.toMatchObject({ statusCode: 404 });
			await acceptWorkspaceInvitation(carol.principal, invitation.id, env);
			await expect(
				acceptWorkspaceInvitation(carol.principal, invitation.id, env),
			).rejects.toMatchObject({ statusCode: 404 });
			const summary = await getWorkspace(carol.principal, aliceWorkspace, env);
			expect(summary.permissions.manage).toBe(false);
			expect(summary.members).toEqual([]);
			await expect(
				requireWorkspaceActor(carol.principal, aliceWorkspace, env),
			).rejects.toMatchObject({ statusCode: 403 });
			expect(await listAuthorizedProjects(carol.principal, env)).toEqual([]);
			const expiring = (
				await inviteWorkspaceMember(
					alice.principal,
					aliceWorkspace,
					{ email: "bob@fixture.example", role: "admin" },
					env,
				)
			).invitation;
			await projectRegistryPool(env).query(
				'UPDATE public."allauthWorkspaceInvitation" SET "expiresAt"=NOW()-INTERVAL \'1 second\' WHERE id=$1',
				[expiring.id],
			);
			await expect(
				acceptWorkspaceInvitation(bob.principal, expiring.id, env),
			).rejects.toMatchObject({ statusCode: 404 });
		});
		it("retains the last owner and prevents administrators elevating themselves or accepting revoked invites", async () => {
			const ownerSeat = (
				await getWorkspace(alice.principal, aliceWorkspace, env)
			).members.find((member) => member.userId === alice.principal.user.id)!;
			await expect(
				changeWorkspaceMember(
					alice.principal,
					aliceWorkspace,
					ownerSeat.id,
					undefined,
					env,
				),
			).rejects.toMatchObject({ statusCode: 409 });
			const carolSeat = (
				await getWorkspace(alice.principal, aliceWorkspace, env)
			).members.find((member) => member.userId === carol.principal.user.id)!;
			await changeWorkspaceMember(
				alice.principal,
				aliceWorkspace,
				carolSeat.id,
				{ role: "admin" },
				env,
			);
			await expect(
				changeWorkspaceMember(
					carol.principal,
					aliceWorkspace,
					carolSeat.id,
					{ role: "owner" },
					env,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			const invitation = (
				await inviteWorkspaceMember(
					carol.principal,
					aliceWorkspace,
					{ email: "bob@fixture.example", role: "member" },
					env,
				)
			).invitation;
			await changeWorkspaceMember(
				alice.principal,
				aliceWorkspace,
				carolSeat.id,
				{ role: "member" },
				env,
			);
			await expect(
				acceptWorkspaceInvitation(bob.principal, invitation.id, env),
			).rejects.toMatchObject({ statusCode: 404 });
		});
		it("enforces ownership quotas concurrently and publishes bounded configured limits", async () => {
			const attempts = await Promise.allSettled(
				Array.from({ length: 4 }, (_, index) =>
					createWorkspace(
						bob.principal,
						{
							name: `Quota Workspace ${index}`,
							slug: `quota-workspace-${index}`,
						},
						env,
					),
				),
			);
			expect(
				attempts.filter((result) => result.status === "fulfilled"),
			).toHaveLength(2);
			expect(
				attempts.filter((result) => result.status === "rejected"),
			).toHaveLength(2);
			expect(
				workspaceLimits({
					...env,
					WORKSPACE_MAX_OWNED: "100000",
					WORKSPACE_MAX_APPLICATIONS: "-1",
				}),
			).toMatchObject({
				ownedWorkspaces: 3,
				applicationsPerWorkspace: 5,
				environmentsPerApplication: 2,
			});
		});
		it.each([
			{ emailVerified: false },
			{ banned: true },
			{ directoryDisabled: true },
			{ isAnonymous: true },
		])("revokes workspace management from stored user state despite a prior principal: %j", async (update) => {
			const context = await native.auth.$context;
			await context.adapter.update({
				model: "user",
				where: [{ field: "id", value: alice.principal.user.id }],
				update,
			});
			await expect(
				requireWorkspaceActor(alice.principal, aliceWorkspace, env),
			).rejects.toMatchObject({ statusCode: 403 });
			await context.adapter.update({
				model: "user",
				where: [{ field: "id", value: alice.principal.user.id }],
				update: {
					emailVerified: true,
					banned: false,
					directoryDisabled: false,
					isAnonymous: false,
				},
			});
		});
		it("rejects impersonated/expired stored sessions and never trusts a tenant role or bearer", async () => {
			const pool = projectRegistryPool(env);
			await pool.query(
				'UPDATE public.session SET "impersonatedBy"=$1 WHERE id=$2',
				[global.principal.user.id, alice.principal.session.id],
			);
			await expect(
				requireWorkspaceActor(alice.principal, aliceWorkspace, env),
			).rejects.toMatchObject({ statusCode: 403 });
			await pool.query(
				'UPDATE public.session SET "impersonatedBy"=NULL,"expiresAt"=NOW()-INTERVAL \'1 second\' WHERE id=$1',
				[alice.principal.session.id],
			);
			await expect(
				requireWorkspaceActor(alice.principal, aliceWorkspace, env),
			).rejects.toMatchObject({ statusCode: 403 });
			await pool.query(
				"UPDATE public.session SET \"expiresAt\"=NOW()+INTERVAL '1 day' WHERE id=$1",
				[alice.principal.session.id],
			);
			await expect(
				requireWorkspacePrincipal(
					new Headers({
						...Object.fromEntries(alice.headers),
						authorization: "Bearer forged",
					}),
					env,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			expect(
				await projectAdministrator(
					{ workspaceId: bobWorkspace },
					{
						...alice.principal,
						user: { ...alice.principal.user, role: "admin" },
					},
					env,
				),
			).toBeNull();
		});
		it("registers the workspace broker without granting access to the public client management endpoints", async () => {
			const arbitrary = {
				client_name: "Arbitrary",
				redirect_uris: ["https://attacker.example/callback"],
				scope: "openid",
			};
			await expect(
				native.auth.api.adminCreateOAuthClient({
					headers: alice.headers,
					body: arbitrary,
				}),
			).rejects.toMatchObject({ statusCode: 401 });
			const input = {
				name: "Alice Fixture App",
				slug: "alice-fixture-app",
				primaryOrigin: "https://alice-app.fixture.example",
				origins: [],
				environment: "production" as const,
			};
			const [broker, rejected] = await Promise.all([
				createWorkspaceBroker(alice.principal, aliceWorkspace, input, env),
				native.auth.api
					.createOAuthClient({ headers: bob.headers, body: arbitrary })
					.then(
						() => false,
						() => true,
					),
			]);
			expect(rejected).toBe(true);
			const saved = (await native.auth.$context).adapter;
			const client = await saved.findOne<Record<string, unknown>>({
				model: "oauthClient",
				where: [{ field: "clientId", value: broker.clientId }],
			});
			expect(client).toMatchObject({
				scopes: ["openid", "profile", "email"],
				grantTypes: ["authorization_code"],
				requirePKCE: true,
				skipConsent: false,
			});
			expect(client?.redirectUris).toEqual([
				`${input.primaryOrigin}/api/allauth/callback/allauth`,
				"https://alice-fixture-app-accounts.allauth.co/api/auth/callback/allauth",
				"https://alice-fixture-app-api.allauth.co/api/auth/callback/allauth",
			]);
			expect(client?.clientSecret).not.toBe(broker.clientSecret);
			await expect(
				native.auth.api.adminCreateOAuthClient({
					headers: alice.headers,
					body: arbitrary,
				}),
			).rejects.toMatchObject({ statusCode: 401 });
		});
		it("isolates application groups and development/production data while bounding schema provisioning", async () => {
			const credentials = {
				clientId: "fixture-broker",
				clientSecret: "fixture-broker-secret",
			};
			const first = await provisionProject(
				{
					name: "Alice Production",
					slug: "alice-production",
					primaryOrigin: "https://alice.fixture.example",
					origins: [],
					environment: "production",
				},
				credentials,
				alice.principal.user.id,
				env,
				{ workspaceId: aliceWorkspace, principal: alice.principal },
			);
			productionSlug = first.slug;
			const development = await provisionProject(
				{
					name: "Alice Development",
					slug: "alice-development",
					primaryOrigin: "http://localhost:4321",
					origins: [],
					environment: "development",
					applicationId: first.applicationId,
				},
				credentials,
				alice.principal.user.id,
				env,
				{ workspaceId: aliceWorkspace, principal: alice.principal },
			);
			expect(first.schemaName).not.toBe(development.schemaName);
			expect(first.applicationId).toBe(development.applicationId);
			await expect(
				provisionProject(
					{
						name: "Duplicate development",
						slug: "duplicate-development",
						primaryOrigin: "http://localhost:5321",
						origins: [],
						applicationId: first.applicationId,
						environment: "development",
					},
					credentials,
					alice.principal.user.id,
					env,
					{ workspaceId: aliceWorkspace, principal: alice.principal },
				),
			).rejects.toMatchObject({
				statusCode: 409,
				message: "This application already has a development environment.",
			});
			expect(
				(await listAuthorizedProjects(alice.principal, env)).map(
					(row) => row.id,
				),
			).toEqual([first.id, development.id]);
			expect(await listAuthorizedProjects(bob.principal, env)).toEqual([]);
			await expect(
				provisionProject(
					{
						name: "Cross Workspace",
						slug: "cross-workspace",
						primaryOrigin: "https://cross.fixture.example",
						origins: [],
						applicationId: first.applicationId,
						environment: "development",
					},
					credentials,
					bob.principal.user.id,
					env,
					{ workspaceId: bobWorkspace, principal: bob.principal },
				),
			).rejects.toMatchObject({ statusCode: 404 });
			await expect(
				provisionProject(
					{
						name: "Over Quota",
						slug: "over-quota",
						primaryOrigin: "https://over.fixture.example",
						origins: [],
					},
					credentials,
					alice.principal.user.id,
					env,
					{ workspaceId: aliceWorkspace, principal: alice.principal },
				),
			).rejects.toMatchObject({ statusCode: 409 });
			expect(
				(
					await projectRegistryPool(env).query(
						"SELECT id FROM public.\"allauthProject\" WHERE slug IN ('cross-workspace','over-quota')",
					)
				).rows,
			).toHaveLength(0);
			expect(
				(await listAuthorizedProjects(global.principal, env)).map(
					(row) => row.id,
				),
			).toContain(first.id);
			expect(await projectAdministrator(first, alice.principal, env)).toEqual(
				alice.principal,
			);
			expect(await projectAdministrator(first, bob.principal, env)).toBeNull();
			await expect(
				deleteWorkspace(alice.principal, aliceWorkspace, env),
			).rejects.toMatchObject({ statusCode: 409 });
		}, 30000);
		it("requires an explicit workspace for ordinary and global application creation", async () => {
			const pool = projectRegistryPool(env);
			const before = Number(
				(
					await pool.query<{ total: string }>(
						'SELECT COUNT(*)::text AS total FROM public."oauthClient"',
					)
				).rows[0]!.total,
			);
			for (const actor of [alice, global]) {
				const request = new Request(
					"http://localhost:3000/api/admin/projects",
					{
						method: "POST",
						headers: {
							...Object.fromEntries(actor.headers),
							"content-type": "application/json",
						},
						body: JSON.stringify({
							name: "Unscoped application",
							slug: `unscoped-${actor.principal.user.id.slice(0, 8).toLowerCase()}`,
							primaryOrigin: "https://unscoped.fixture.example",
							origins: [],
							environment: "production",
						}),
					},
				);
				const response = await projectPOST(request);
				expect(response.status).toBe(400);
				expect(await response.json()).toMatchObject({
					error: "Choose a workspace for this application.",
				});
			}
			expect(
				Number(
					(
						await pool.query<{ total: string }>(
							'SELECT COUNT(*)::text AS total FROM public."oauthClient"',
						)
					).rows[0]!.total,
				),
			).toBe(before);
			expect(
				(
					await pool.query(
						'SELECT id FROM public."allauthProject" WHERE "primaryOrigin"=\'https://unscoped.fixture.example\'',
					)
				).rows,
			).toHaveLength(0);
		}, 30000);
		it("refuses implicit or mismatched workspace authority before provisioning a namespace", async () => {
			const input = {
				name: "Unscoped registry app",
				slug: "unscoped-registry-app",
				primaryOrigin: "https://registry.fixture.example",
				origins: [],
			};
			const broker = {
				clientId: "fixture-broker",
				clientSecret: "fixture-broker-secret",
			};
			// @ts-expect-error Untyped callers must not bypass mandatory workspace authority.
			const unscoped = provisionProject(
				input,
				broker,
				global.principal.user.id,
				env,
			);
			await expect(unscoped).rejects.toMatchObject({ statusCode: 400 });
			await expect(
				provisionProject(
					{ ...input, workspaceId: bobWorkspace },
					broker,
					alice.principal.user.id,
					env,
					{ workspaceId: aliceWorkspace, principal: alice.principal },
				),
			).rejects.toMatchObject({ statusCode: 400 });
			await expect(
				provisionProject(input, broker, alice.principal.user.id, env, {
					workspaceId: bobWorkspace,
					principal: alice.principal,
				}),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				createWorkspaceBroker(
					alice.principal,
					aliceWorkspace,
					{ ...input, workspaceId: bobWorkspace },
					env,
				),
			).rejects.toMatchObject({ statusCode: 400 });
			expect(
				(
					await projectRegistryPool(env).query(
						"SELECT id FROM public.\"allauthProject\" WHERE slug='unscoped-registry-app'",
					)
				).rows,
			).toHaveLength(0);
		});
		it("creates a workspace through the actual client route and requires same-origin bounded input", async () => {
			const request = (origin = "http://localhost:3000") =>
				new Request("http://localhost:3000/api/workspaces", {
					method: "POST",
					headers: {
						...Object.fromEntries(alice.headers),
						origin,
						"content-type": "application/json",
					},
					body: JSON.stringify({
						name: "Actual Route Workspace",
						slug: "actual-route-workspace",
					}),
				});
			expect(
				(await workspacePOST(request("https://foreign.example"))).status,
			).toBe(403);
			const response = await workspacePOST(request());
			expect(response.status).toBe(201);
			expect(response.headers.get("cache-control")).toBe("no-store");
			const value = (await response.json()) as { workspace: { id: string } };
			expect(value).toMatchObject({
				workspace: { role: "owner", name: "Actual Route Workspace" },
				limits: { ownedWorkspaces: 3 },
			});
			routeWorkspaceId = value.workspace.id;
		});
		it("provisions through the actual ordinary client app route and cleans native broker credentials when quota rejects", async () => {
			const request = (slug: string, workspaceId = routeWorkspaceId) =>
				new Request("http://localhost:3000/api/admin/projects", {
					method: "POST",
					headers: {
						...Object.fromEntries(alice.headers),
						"content-type": "application/json",
					},
					body: JSON.stringify({
						name: "Actual Client App",
						slug,
						workspaceId,
						primaryOrigin: "https://actual-app.fixture.example",
						origins: [],
						environment: "production",
					}),
				});
			expect(
				(await projectPOST(request("foreign-client-app", bobWorkspace))).status,
			).toBe(403);
			const response = await projectPOST(request("actual-client-app"));
			expect(response.status).toBe(201);
			const value = (await response.json()) as {
				project: { id: string; workspaceId: string };
				proxySecret: string;
			};
			expect(value.project.workspaceId).toBe(routeWorkspaceId);
			expect(value.proxySecret).toMatch(/^[a-f0-9]{64}$/);
			const pool = projectRegistryPool(env);
			const before = Number(
				(
					await pool.query<{ total: string }>(
						'SELECT COUNT(*)::text AS total FROM public."oauthClient"',
					)
				).rows[0]!.total,
			);
			expect((await projectPOST(request("over-quota-client-app"))).status).toBe(
				409,
			);
			expect(
				Number(
					(
						await pool.query<{ total: string }>(
							'SELECT COUNT(*)::text AS total FROM public."oauthClient"',
						)
					).rows[0]!.total,
				),
			).toBe(before);
			expect(
				(
					await pool.query(
						"SELECT id FROM public.\"allauthProject\" WHERE slug='over-quota-client-app'",
					)
				).rows,
			).toHaveLength(0);
		}, 30000);
		it("lists registered platform applications only for a live platform administrator", async () => {
			const clientId = `fixture-${randomUUID()}`;
			const database = projectRegistryPool(env);
			await database.query(
				`INSERT INTO public."oauthClient"(id,"clientId","clientSecret","referenceId","redirectUris",name,metadata)
				 VALUES ($1,$1,'fixture-stored-secret','allauth:platform','[]','Console fixture','{"allauthAllowLocalhost":true}')`,
				[clientId],
			);
			const read = (headers: Headers) =>
				consoleApplications(
					new Request(`${env.BETTER_AUTH_URL}/api/admin/applications`, {
						headers,
					}),
				);
			expect((await read(alice.headers)).status).toBe(403);
			const result = await read(global.headers);
			expect(result.status).toBe(200);
			const body = await result.text();
			expect(JSON.parse(body)).toMatchObject({
				applications: expect.arrayContaining([
					expect.objectContaining({
						client_id: clientId,
						client_name: "Console fixture",
						allowLocalhost: true,
					}),
				]),
			});
			expect(body).not.toContain("fixture-stored-secret");
		});

		it("writes platform application settings and resources atomically", async () => {
			const headers = new Headers(global.headers);
			headers.set("content-type", "application/json");
			const path = `${env.BETTER_AUTH_URL}/api/admin/applications`;
			const create = await createConsoleApplication(
				new Request(path, {
					method: "POST",
					headers,
					body: JSON.stringify({
						name: "Console write fixture",
						kind: "confidential",
						redirectUris: ["https://client.fixture.example/callback"],
						resourceURI: "https://api.fixture.example/first",
					}),
				}),
			);
			expect(create.status).toBe(201);
			const created = (await create.json()) as {
				application: { client_id: string };
				clientSecret: string;
			};
			expect(created.clientSecret).toMatch(/^[a-zA-Z]{32}$/);
			const clientId = created.application.client_id;
			const context = { params: Promise.resolve({ clientId }) };
			const url = `${path}/${clientId}`;
			const change = await updateConsoleApplication(
				new Request(url, {
					method: "PATCH",
					headers,
					body: JSON.stringify({
						name: "Renamed console fixture",
						redirectUris: ["https://client.fixture.example/updated"],
						resourceURI: "https://api.fixture.example/second",
					}),
				}),
				context,
			);
			expect(change.status).toBe(200);
			expect(await change.json()).toMatchObject({
				application: {
					client_id: clientId,
					client_name: "Renamed console fixture",
					resourceURI: "https://api.fixture.example/second",
				},
			});
			const { rows } = await projectRegistryPool(env).query(
				'SELECT "resourceId" FROM public."oauthClientResource" WHERE "clientId"=$1',
				[clientId],
			);
			expect(rows).toEqual([
				{ resourceId: "https://api.fixture.example/second" },
			]);
			expect(
				(
					await deleteConsoleApplication(
						new Request(url, { method: "DELETE", headers }),
						context,
					)
				).status,
			).toBe(200);
			expect(
				(
					await projectRegistryPool(env).query(
						'SELECT 1 FROM public."oauthClient" WHERE "clientId"=$1',
						[clientId],
					)
				).rowCount,
			).toBe(0);
		});

		it("uses the parent's actual scoped native console guards for owners and rejects foreign/root/revoked authority", async () => {
			await withProjectAuthEngine(
				productionSlug,
				async ({ engine }, _env, project) => {
					await seedTenantUser(project, "tenant@fixture.example", "user");
					const overview = await tenantRequest(
						engine,
						project.slug,
						"/control/overview",
						alice.headers,
					);
					expect(overview.status).toBe(200);
					expect(await overview.json()).toMatchObject({ totals: { users: 1 } });
					expect(
						(
							await tenantRequest(
								engine,
								project.slug,
								"/control/overview",
								bob.headers,
							)
						).status,
					).toBe(403);
				},
				env,
			);
			const request = (headers: Headers, path: string) =>
				new Request(`${env.BETTER_AUTH_URL}${path}`, { headers });
			const users = await consoleUsers(
				request(alice.headers, `/api/admin/users?project=${productionSlug}`),
			);
			expect(users.status).toBe(200);
			expect(await users.json()).toMatchObject({
				users: [expect.objectContaining({ email: "tenant@fixture.example" })],
				total: 1,
			});
			expect(
				(
					await consoleUsers(
						request(bob.headers, `/api/admin/users?project=${productionSlug}`),
					)
				).status,
			).toBeGreaterThanOrEqual(400);
			expect(
				(await consoleUsers(request(alice.headers, "/api/admin/users"))).status,
			).toBe(403);
			expect(
				(
					await authConfigurationRoute(
						request(
							alice.headers,
							`/api/admin/configuration?project=${productionSlug}`,
						),
					)
				).status,
			).toBe(200);
			expect(
				(
					await authConfigurationRoute(
						request(
							bob.headers,
							`/api/admin/configuration?project=${productionSlug}`,
						),
					)
				).status,
			).toBeGreaterThanOrEqual(400);
			expect(
				(
					await authConfigurationRoute(
						request(alice.headers, "/api/admin/configuration"),
					)
				).status,
			).toBe(403);
			const seat = (
				await getWorkspace(alice.principal, aliceWorkspace, env)
			).members.find((member) => member.userId === carol.principal.user.id)!;
			await changeWorkspaceMember(
				alice.principal,
				aliceWorkspace,
				seat.id,
				{ role: "admin" },
				env,
			);
			expect(
				(
					await consoleUsers(
						request(
							carol.headers,
							`/api/admin/users?project=${productionSlug}`,
						),
					)
				).status,
			).toBe(200);
			await changeWorkspaceMember(
				alice.principal,
				aliceWorkspace,
				seat.id,
				{ role: "member" },
				env,
			);
			expect(
				(
					await consoleUsers(
						request(
							carol.headers,
							`/api/admin/users?project=${productionSlug}`,
						),
					)
				).status,
			).toBeGreaterThanOrEqual(400);
			await withProjectAuthEngine(
				productionSlug,
				async ({ engine }, _env, project) => {
					expect(
						(
							await tenantRequest(
								engine,
								project.slug,
								"/control/overview",
								carol.headers,
							)
						).status,
					).toBe(403);
				},
				env,
			);
		}, 30000);
		it("requires native account ownership transfer and the database also prevents direct orphaning", async () => {
			await expect(
				assertWorkspaceAccountDeletion(alice.principal.user.id, env),
			).rejects.toMatchObject({ statusCode: 409 });
			await expect(
				projectRegistryPool(env).query(
					'DELETE FROM public."user" WHERE id=$1',
					[alice.principal.user.id],
				),
			).rejects.toMatchObject({ code: "23514" });
			expect(
				(await getWorkspace(alice.principal, aliceWorkspace, env)).members.some(
					(member) =>
						member.userId === alice.principal.user.id &&
						member.role === "owner",
				),
			).toBe(true);
			await expect(
				assertWorkspaceAccountDeletion(carol.principal.user.id, env),
			).resolves.toBeUndefined();
		});
		/** @see ../projects/management-plugin.ts (trusted selected workspace authority contract) */
		it("permits actual workspace owners in native project administration and denies revoked membership or tenant-only admin", async () => {
			await withProjectAuthEngine(
				productionSlug,
				async ({ engine }, _env, project) => {
					const nativeRequest = (actor: Actor, path: string, body?: unknown) =>
						engine.dispatch(
							new Request(
								`${env.BETTER_AUTH_URL}/api/projects/${productionSlug}/auth${path}`,
								{
									method: body === undefined ? "GET" : "POST",
									headers: {
										...Object.fromEntries(actor.headers),
										"x-real-ip": "192.0.2.94",
										...(body === undefined
											? {}
											: { "content-type": "application/json" }),
									},
									...(body === undefined ? {} : { body: JSON.stringify(body) }),
								},
							),
						);
					expect(alice.principal.user.role).toBe("user");
					const listed = await nativeRequest(
						alice,
						"/project-admin/list-users",
					);
					expect(listed.status).toBe(200);
					expect(listed.headers.get("cache-control")).toBe("no-store");
					const created = await nativeRequest(
						alice,
						"/project-admin/create-user",
						{
							name: "Workspace managed user",
							email: "workspace-managed@fixture.example",
						},
					);
					expect(created.status).toBe(200);
					expect(await created.json()).toMatchObject({
						user: {
							email: "workspace-managed@fixture.example",
							emailVerified: false,
							role: "user",
						},
					});
					expect(
						(await nativeRequest(bob, "/project-admin/list-users")).status,
					).toBe(403);
					const seat = (
						await getWorkspace(alice.principal, aliceWorkspace, env)
					).members.find(
						(member) => member.userId === carol.principal.user.id,
					)!;
					await changeWorkspaceMember(
						alice.principal,
						aliceWorkspace,
						seat.id,
						{ role: "admin" },
						env,
					);
					expect(
						(await nativeRequest(carol, "/project-admin/list-users")).status,
					).toBe(200);
					await changeWorkspaceMember(
						alice.principal,
						aliceWorkspace,
						seat.id,
						{ role: "member" },
						env,
					);
					expect(
						(await nativeRequest(carol, "/project-admin/list-users")).status,
					).toBe(403);
					const password = "fixture-tenant-admin-password";
					const tenantAdmin = await seedTenantUser(
						project,
						"tenant-admin@fixture.example",
						"admin",
						password,
					);
					const login = await signInTenant(
						project,
						tenantAdmin.email,
						password,
					);
					expect(login.status).toBe(200);
					const tenantHeaders = new Headers({
						cookie: login.headers
							.getSetCookie()
							.map((value) => value.split(";", 1)[0])
							.join("; "),
						origin: "http://localhost:3000",
					});
					const tenant = await (
						await tenantRequest(
							engine,
							project.slug,
							"/get-session",
							tenantHeaders,
						)
					).json();
					expect(tenant).toMatchObject({ user: { role: "admin" } });
					expect(
						(
							await nativeRequest(
								{ headers: tenantHeaders, principal: alice.principal },
								"/project-admin/list-users",
							)
						).status,
					).toBe(403);
				},
				env,
			);
		}, 30000);
		it("serializes direct concurrent owner removals so one owner always survives", async () => {
			const workspace = (
				await createWorkspace(
					alice.principal,
					{ name: "Concurrent Owner Guard", slug: "concurrent-owner-guard" },
					env,
				)
			).workspace;
			const invite = (
				await inviteWorkspaceMember(
					alice.principal,
					workspace.id,
					{ email: carol.principal.user.email, role: "owner" },
					env,
				)
			).invitation;
			await acceptWorkspaceInvitation(carol.principal, invite.id, env);
			const pool = new Pool({
				connectionString: String(env.DATABASE_URL),
				max: 2,
			});
			const first = await pool.connect();
			const second = await pool.connect();
			try {
				await first.query("BEGIN");
				await second.query("BEGIN");
				await first.query(
					'DELETE FROM public."allauthWorkspaceMember" WHERE "workspaceId"=$1 AND "userId"=$2',
					[workspace.id, alice.principal.user.id],
				);
				await second.query(
					'DELETE FROM public."allauthWorkspaceMember" WHERE "workspaceId"=$1 AND "userId"=$2',
					[workspace.id, carol.principal.user.id],
				);
				const results = await Promise.allSettled([
					first.query("COMMIT"),
					second.query("COMMIT"),
				]);
				expect(
					results.filter((result) => result.status === "fulfilled"),
				).toHaveLength(1);
				expect(
					results.filter((result) => result.status === "rejected"),
				).toHaveLength(1);
				expect(
					(
						await projectRegistryPool(env).query(
							'SELECT id FROM public."allauthWorkspaceMember" WHERE "workspaceId"=$1 AND role=\'owner\'',
							[workspace.id],
						)
					).rows,
				).toHaveLength(1);
			} finally {
				await first.query("ROLLBACK");
				await second.query("ROLLBACK");
				first.release();
				second.release();
				await pool.end();
			}
		});
		it("updates only stored broker callbacks for fully active domains and denies arbitrary native client updates", async () => {
			const pool = projectRegistryPool(env);
			const project = await getProject(productionSlug, env);

			const broker = await createWorkspaceBroker(
				alice.principal,
				aliceWorkspace,
				{
					name: project.name,
					slug: project.slug,
					primaryOrigin: project.primaryOrigin,
					origins: [],
				},
				env,
			);
			await pool.query(
				'UPDATE public."allauthProject" SET "brokerClientId"=$1,"brokerSecret"=$2 WHERE id=$3',
				[
					broker.clientId,
					await symmetricEncrypt({
						key: String(env.BETTER_AUTH_SECRET),
						data: broker.clientSecret,
					}),
					project.id,
				],
			);
			const activePair = randomUUID();
			const pendingPair = randomUUID();
			await pool.query(
				'INSERT INTO public."allauthDomainPair" (id,"projectId",domain,"createdBy") VALUES ($1,$2,\'fixturecustomer.net\',$3),($4,$2,\'pendingcustomer.net\',$3)',
				[activePair, project.id, alice.principal.user.id, pendingPair],
			);
			for (const kind of ["accounts", "frontend-api"])
				await pool.query(
					'INSERT INTO public."allauthCustomHostname" (id,"pairId","projectId",kind,hostname,"proofToken","ownershipVerifiedAt","providerStatus","sslStatus","routingVerifiedAt") VALUES ($1,$2,$3,$4,$5,\'fixture-proof\',NOW(),\'active\',\'active\',NOW()),($6,$7,$3,$4,$8,\'fixture-proof\',NULL,\'pending\',\'pending\',NULL)',
					[
						randomUUID(),
						activePair,
						project.id,
						kind,
						`${kind}.fixturecustomer.net`,
						randomUUID(),
						pendingPair,
						`${kind}.pendingcustomer.net`,
					],
				);
			const configured = {
				...env,
				CLOUDFLARE_SAAS_ZONE_ID: "0".repeat(32),
				CLOUDFLARE_SAAS_API_TOKEN: "fixture-provider-token-never-sent",
				CLOUDFLARE_SAAS_CNAME_TARGET: "saas.allauth.co",
				CLOUDFLARE_SAAS_READY: "true",
			};
			const storedMetadata = {
				unrelatedSentinel: "preserved",
				allauthOrganizationIds: ["fixture-organization"],
				allauthResourceURI: "https://resource.fixture.example",
			};
			const adapter = (await native.auth.$context).adapter;
			await adapter.update({
				model: "oauthClient",
				where: [{ field: "clientId", value: broker.clientId }],
				update: { metadata: storedMetadata },
			});
			await expect(
				native.auth.api.adminUpdateOAuthClient({
					headers: alice.headers,
					body: {
						client_id: broker.clientId,
						update: { redirect_uris: ["https://attacker.example/callback"] },
					},
				}),
			).rejects.toMatchObject({ statusCode: 401 });
			await expect(
				updateProjectBrokerRedirects(
					alice.principal,
					project,
					["https://accounts.pendingcustomer.net"],
					configured,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				updateProjectBrokerRedirects(bob.principal, project, [], configured),
			).rejects.toMatchObject({ statusCode: 403 });
			await expect(
				updateProjectBrokerRedirects(
					alice.principal,
					project,
					["https://attacker.example"],
					configured,
				),
			).rejects.toMatchObject({ statusCode: 403 });
			await updateProjectBrokerRedirects(
				alice.principal,
				project,
				["https://accounts.fixturecustomer.net"],
				configured,
			);
			const retained = await adapter.findOne<{ metadata: unknown }>({
				model: "oauthClient",
				where: [{ field: "clientId", value: broker.clientId }],
			});
			expect(
				typeof retained?.metadata === "string"
					? JSON.parse(retained.metadata)
					: retained?.metadata,
			).toMatchObject({
				...storedMetadata,
				allauthProjectBroker: project.slug,
				allauthWorkspaceId: aliceWorkspace,
				allauthAllowLocalhost: false,
			});
			const read = () =>
				adapter.findOne<{ redirectUris: string[] }>({
					model: "oauthClient",
					where: [{ field: "clientId", value: broker.clientId }],
				});
			expect((await read())?.redirectUris).toEqual([
				`${project.primaryOrigin}/api/allauth/callback/allauth`,
				`https://${project.slug}-accounts.allauth.co/api/auth/callback/allauth`,
				`https://${project.slug}-api.allauth.co/api/auth/callback/allauth`,
				"https://accounts.fixturecustomer.net/api/auth/callback/allauth",
				"https://frontend-api.fixturecustomer.net/api/auth/callback/allauth",
			]);
			await pool.query(
				'UPDATE public."allauthDomainPair" SET deleting=true WHERE id=$1',
				[activePair],
			);
			await updateProjectBrokerRedirects(
				alice.principal,
				project,
				[],
				configured,
			);
			expect(
				(await read())?.redirectUris.some((uri) =>
					uri.includes("fixturecustomer.net"),
				),
			).toBe(false);
			await expect(
				native.auth.api.updateOAuthClient({
					headers: alice.headers,
					body: {
						client_id: broker.clientId,
						update: { redirect_uris: ["https://attacker.example/callback"] },
					},
				}),
			).rejects.toMatchObject({ statusCode: 401 });
		});
		it("rolls back workspace membership and legacy audit when the immutable event write fails", async () => {
			const pool = projectRegistryPool(env);
			await pool.query(
				"CREATE FUNCTION public.fixture_reject_workspace_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.type='workspace.created' THEN RAISE EXCEPTION 'fixture rejected audit'; END IF; RETURN NEW; END; $$",
			);
			await pool.query(
				'CREATE TRIGGER fixture_reject_workspace_audit BEFORE INSERT ON public."allauthEvent" FOR EACH ROW EXECUTE FUNCTION public.fixture_reject_workspace_audit()',
			);
			try {
				await expect(
					createWorkspace(
						global.principal,
						{ name: "Rejected Workspace", slug: "rejected-workspace" },
						env,
					),
				).rejects.toThrow("fixture rejected audit");
				expect(
					(
						await pool.query(
							"SELECT id FROM public.\"allauthWorkspace\" WHERE slug='rejected-workspace'",
						)
					).rows,
				).toHaveLength(0);
			} finally {
				await pool.query(
					'DROP TRIGGER fixture_reject_workspace_audit ON public."allauthEvent"',
				);
				await pool.query(
					"DROP FUNCTION public.fixture_reject_workspace_audit()",
				);
			}
		});

		describe("platform workspace directory", () => {
			const directoryId = (n: number) =>
				"98765432-0000-4000-8000-" + String(n).padStart(12, "0");
			const firstWorkspace = directoryId(1);
			const fixtureSearch = "Directory fixture";
			const createdAt = "2025-03-04T01:02:03.000Z";
			let secondaryOwner: Actor;
			let tenantId: string;
			let tenantHeaders: Headers;
			beforeAll(async () => {
				secondaryOwner = await actor("directory-second-owner@fixture.example");
				const pool = projectRegistryPool(env);
				await pool.query(
					`
				INSERT INTO public."allauthWorkspace" (id, name, slug, "createdAt")
				SELECT '98765432-0000-4000-8000-' || lpad(number,12,'0'), 'Directory fixture ' || number || suffix,
					'directory-fixture-' || number, $1
				FROM generate_series(1, 106) AS n
				CROSS JOIN LATERAL (SELECT lpad(n::text, 3, '0') AS number,
					CASE WHEN n=106 THEN ' !%_' ELSE '' END AS suffix) AS label
			`,
					[createdAt],
				);
				await pool.query(
					`
				INSERT INTO public."allauthWorkspaceMember" (id, "workspaceId", "userId", role)
				SELECT 'seat-' || id, id, $1, 'owner' FROM public."allauthWorkspace" WHERE slug LIKE 'directory-fixture-%'
			`,
					[global.principal.user.id],
				);
				await pool.query(
					`
				INSERT INTO public."allauthWorkspaceMember" (id, "workspaceId", "userId", role) VALUES
					('directory-owner-seat', $1, $2, 'owner'),
					('directory-secondary-owner-seat', $1, $3, 'owner'),
					('directory-member-seat', $1, $4, 'member'),
					('directory-admin-seat', '98765432-0000-4000-8000-000000000002', $2, 'admin'),
					('directory-later-member-seat', '98765432-0000-4000-8000-000000000003', $2, 'member');
			`,
					[
						firstWorkspace,
						alice.principal.user.id,
						secondaryOwner.principal.user.id,
						carol.principal.user.id,
					],
				);
				await pool.query(
					`INSERT INTO public.organization (id,name,slug,"createdAt") VALUES ($1,'Native organization','directory-native-org',now())`,
					[firstWorkspace],
				);
				await pool.query(
					`INSERT INTO public.member (id,"organizationId","userId",role,"createdAt") VALUES ('directory-native-owner',$1,$2,'owner',now())`,
					[firstWorkspace, bob.principal.user.id],
				);
				await pool.query(
					`INSERT INTO public."allauthWorkspaceInvitation" (id,"workspaceId",email,role,"expiresAt") VALUES ('directory-pending-owner',$1,'directory-pending-owner@fixture.example','owner',now()+interval '1 day')`,
					[firstWorkspace],
				);
				const credentials = {
					clientId: "fixture-directory-broker",
					clientSecret: "fixture-directory-broker-secret",
				};
				const scope = {
					workspaceId: firstWorkspace,
					principal: global.principal,
				};
				const provision = (
					slug: string,
					environment: "development" | "production",
					applicationId?: string,
				) =>
					provisionProject(
						{
							name: slug,
							slug,
							primaryOrigin: `https://${slug}.fixture.example`,
							origins: [],
							environment,
							applicationId,
						},
						credentials,
						global.principal.user.id,
						env,
						scope,
					);
				const production = await provision(
					"directory-fixture-production",
					"production",
				);
				await provision(
					"directory-fixture-development",
					"development",
					production.applicationId,
				);
				await provision("directory-fixture-other", "production");
				await withProjectAuthEngine(
					production.slug,
					async ({ engine }, _env, project) => {
						const password = "fixture-directory-tenant-password";
						const tenant = await seedTenantUser(
							project,
							alice.principal.user.email,
							"admin",
							password,
						);
						const login = await signInTenant(project, tenant.email, password);
						expect(login.status).toBe(200);
						tenantHeaders = new Headers({
							cookie: login.headers
								.getSetCookie()
								.map((value) => value.split(";", 1)[0])
								.join("; "),
						});
						expect(
							await (
								await tenantRequest(
									engine,
									project.slug,
									"/get-session",
									tenantHeaders,
								)
							).json(),
						).toMatchObject({ user: { role: "admin" } });
						tenantId = tenant.id;
					},
					env,
				);
			}, 30000);
			const request = (
				query = new URLSearchParams(),
				headers = global.headers,
			) => {
				return platformWorkspacesGET(
					new Request(
						`http://localhost:3000/api/admin/platform/workspaces?${query}`,
						{ headers },
					),
				);
			};
			async function page(
				query: Record<string, string>,
			): Promise<PlatformWorkspaceDirectoryPage> {
				const response = await request(new URLSearchParams(query));
				expect(response.status).toBe(200);
				expect(response.headers.get("cache-control")).toBe("no-store");
				return response.json();
			}

			it("paginates all matches in stable order and searches beyond the selector limit", async () => {
				const first = await page({ search: fixtureSearch, limit: "100" });
				expect(first).toMatchObject({ total: 106, offset: 0, limit: 100 });
				expect(first.workspaces).toHaveLength(100);
				expect(first.workspaces.at(-1)?.id).toBe(directoryId(100));
				const second = await page({ search: fixtureSearch, offset: "100" });
				expect(second).toMatchObject({ total: 106, offset: 100, limit: 25 });
				expect(second.workspaces.map((row) => row.id)).toEqual(
					Array.from({ length: 6 }, (_, index) => directoryId(101 + index)),
				);
				expect(await page({ search: fixtureSearch, offset: "106" })).toEqual({
					total: 106,
					offset: 106,
					limit: 25,
					workspaces: [],
				});
				for (const search of ["!%_", "%", "_", "DIRECTORY-FIXTURE-106"]) {
					expect(
						(await page({ search })).workspaces.map((row) => row.id),
					).toEqual([directoryId(106)]);
				}
				expect((await page({ search: "' OR 1=1 --" })).total).toBe(0);
			});

			it("projects root owners and counts, and filters exact stored memberships across roles", async () => {
				const { workspaces } = await page({
					search: secondaryOwner.principal.user.email.toUpperCase(),
				});
				expect(workspaces).toEqual([
					{
						id: firstWorkspace,
						name: "Directory fixture 001",
						slug: "directory-fixture-001",
						createdAt,
						protected: false,
						owners: [alice, secondaryOwner, global].map(
							({
								principal: {
									user: { id, name, email },
								},
							}) => ({ id, name, email }),
						),
						memberCount: 4,
						applicationCount: 2,
						environmentCount: 3,
						membershipRole: null,
					},
				]);
				expect(
					(
						await page({ search: secondaryOwner.principal.user.name })
					).workspaces.map((row) => row.id),
				).toEqual([firstWorkspace]);
				expect(
					(await page({ search: "directory-pending-owner@fixture.example" }))
						.total,
				).toBe(0);
				expect((await page({ search: "Tenant shadow owner" })).total).toBe(0);
				expect(
					(
						await page({
							search: fixtureSearch,
							accountId: alice.principal.user.id,
						})
					).workspaces.map(({ id, membershipRole }) => [id, membershipRole]),
				).toEqual([
					[firstWorkspace, "owner"],
					[directoryId(2), "admin"],
					[directoryId(3), "member"],
				]);
				for (const accountId of [
					alice.principal.user.email,
					bob.principal.user.id,
					tenantId,
				]) {
					expect((await page({ search: fixtureSearch, accountId })).total).toBe(
						0,
					);
				}
				expect(
					(await page({ search: "AllAuth platform" })).workspaces,
				).toMatchObject([
					{
						id: platformWorkspaceId,
						protected: true,
						owners: [],
						memberCount: 0,
						membershipRole: null,
					},
				]);
			});

			it("requires fresh root platform authority for workspace and account reads", async () => {
				const unattached = await actor("directory-unattached@fixture.example");
				const userId = unattached.principal.user.id;
				const accountList = (headers: Headers) =>
					consoleUsers(
						new Request(
							`http://localhost:3000/api/admin/users?${new URLSearchParams({ search: userId })}`,
							{ headers },
						),
					);
				const accountDetail = (headers: Headers) =>
					consoleUser(
						new Request(
							`http://localhost:3000/api/admin/users/${encodeURIComponent(userId)}`,
							{ headers },
						),
						{ params: Promise.resolve({ userId }) },
					);
				const statusCodes = async (headers: Headers) =>
					(
						await Promise.all([
							request(new URLSearchParams(), headers),
							accountList(headers),
							accountDetail(headers),
						])
					).map((response) => response.status);
				const accounts = await accountList(global.headers);
				const account = await accountDetail(global.headers);
				expect(accounts.status).toBe(200);
				expect(account.status).toBe(200);
				expect(await accounts.json()).toMatchObject({
					total: 1,
					users: [{ id: userId }],
				});
				expect(await account.json()).toMatchObject({ user: { id: userId } });
				expect(await page({ accountId: userId })).toEqual({
					workspaces: [],
					total: 0,
					offset: 0,
					limit: 25,
				});
				expect(await statusCodes(new Headers())).toEqual([401, 401, 401]);
				expect(await statusCodes(tenantHeaders)).toEqual([401, 401, 401]);
				for (const scoped of [alice, carol, secondaryOwner]) {
					expect(await statusCodes(scoped.headers)).toEqual([403, 403, 403]);
				}
				const bearer = new Headers(global.headers);
				bearer.set("authorization", "Bearer local-fixture-token");
				expect(await statusCodes(bearer)).toEqual([403, 403, 403]);
				const pool = projectRegistryPool(env);
				try {
					await pool.query(
						"UPDATE public.\"user\" SET role='user' WHERE id=$1",
						[global.principal.user.id],
					);
					expect(await statusCodes(global.headers)).toEqual([403, 403, 403]);
					await pool.query(
						'UPDATE public."user" SET role=\'admin\',"directoryDisabled"=true WHERE id=$1',
						[global.principal.user.id],
					);
					expect(await statusCodes(global.headers)).toEqual([403, 403, 403]);
					await pool.query(
						'UPDATE public."user" SET "directoryDisabled"=false WHERE id=$1',
						[global.principal.user.id],
					);
					await pool.query(
						'UPDATE public.session SET "impersonatedBy"=$1 WHERE id=$2',
						[alice.principal.user.id, global.principal.session.id],
					);
					expect(await statusCodes(global.headers)).toEqual([403, 403, 403]);
				} finally {
					await pool.query(
						'UPDATE public."user" SET role=\'admin\',"directoryDisabled"=false WHERE id=$1',
						[global.principal.user.id],
					);
					await pool.query(
						'UPDATE public.session SET "impersonatedBy"=NULL WHERE id=$1',
						[global.principal.session.id],
					);
				}
			});

			it("rejects malformed or scoped workspace directory queries", async () => {
				for (const query of [
					"project=",
					"project=tenant",
					"project=&project=tenant",
					"workspace=",
					"workspaceId=",
					"search=&search=",
					"accountId=",
					"limit=",
					"limit=101",
					"offset=-1",
					"offset=1e2",
					"search=%00",
					"unknown=1",
				]) {
					expect(
						(await request(new URLSearchParams(query))).status,
						query,
					).toBe(400);
				}
			});
		});

		describe("owner removal of unused applications", () => {
			/** @see ../../../../docs/SELF_HOSTING.md */
			it("registers only owned callbacks on a direct self-host and recognizes untouched legacy broker pairs", async () => {
				const selfHosted = {
					...env,
					ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
					ALLAUTH_HOSTING_BASE_DOMAIN: "",
				};
				const owner = await actor("own-callbacks@fixture.example");
				const workspaceId = (
					await createWorkspace(
						owner.principal,
						{ name: "Own callbacks", slug: "own-callbacks" },
						selfHosted,
					)
				).workspace.id;
				const create = (
					environment: Project["environment"],
					applicationId?: string,
				) =>
					provisionProject(
						{
							name: "Self hosted",
							slug: `owned-callbacks-${environment}`,
							primaryOrigin: `https://${environment}.fixture.example`,
							origins: [],
							environment,
							applicationId,
						},
						undefined,
						owner.principal.user.id,
						selfHosted,
						{ workspaceId, principal: owner.principal },
					);
				const production = await create("production");
				const development = await create(
					"development",
					production.applicationId,
				);
				const target = { workspaceId, applicationId: production.applicationId };
				const check = () =>
					previewApplicationRemoval(owner.principal, target, selfHosted);
				const database = projectRegistryPool(selfHosted);
				expect((await check()).blocked).toBeNull();
				for (const project of [production, development]) {
					const direct = `${project.primaryOrigin}/api/allauth/callback/allauth`;
					const row = await database.query(
						'SELECT "redirectUris" FROM public."oauthClient" WHERE "clientId"=$1',
						[project.brokerClientId],
					);
					expect(row.rows[0]?.redirectUris).toEqual([direct]);
					const replace = (uris: string[]) =>
						database.query(
							'UPDATE public."oauthClient" SET "redirectUris"=$1 WHERE "clientId"=$2',
							[JSON.stringify(uris), project.brokerClientId],
						);
					await replace([direct, "https://unrelated.fixture.example/callback"]);
					expect((await check()).blocked).toContain("identity connection");
					await replace([
						direct,
						...["accounts", "api"].map(
							(kind) =>
								`https://${project.slug}-${kind}.allauth.co/api/auth/callback/allauth`,
						),
					]);
					expect((await check()).blocked).toBeNull();
				}
				await removeUnusedApplication(
					owner.principal,
					target,
					{ confirmation: "Self hosted", revision: (await check()).revision },
					selfHosted,
				);
				await expect(check()).rejects.toMatchObject({ statusCode: 404 });
			}, 30000);
			async function removalData(response: Response) {
				expect(response.status).toBe(200);
				return (await response.json()) as {
					revision: string;
					blocked: string | null;
					environments: unknown[];
				};
			}
			async function setup(label: string) {
				const owner = await actor(`${label}@fixture.example`);
				const workspaceId = (
					await createWorkspace(
						owner.principal,
						{ name: label, slug: label },
						env,
					)
				).workspace.id;
				const provision = (
					environment: Project["environment"],
					applicationId?: string,
				) =>
					provisionProject(
						{
							name: "Example",
							slug: `${label}-${environment}`,
							primaryOrigin: "https://empty.fixture.example",
							origins: [],
							environment,
							applicationId,
						},
						undefined,
						owner.principal.user.id,
						env,
						{ workspaceId, principal: owner.principal },
					);
				const first = await provision("production");
				const applicationId = first.applicationId;
				const params = Promise.resolve({ workspaceId, applicationId });
				const url = `http://localhost:3000/api/workspaces/${workspaceId}/applications/${applicationId}`;
				const preview = (headers = owner.headers) =>
					previewApplication(new Request(url, { headers }), { params });
				const remove = (
					revision: string,
					confirmation = "Example",
					headers = owner.headers,
				) =>
					removeApplication(
						new Request(url, {
							method: "DELETE",
							headers: {
								...Object.fromEntries(headers),
								"content-type": "application/json",
							},
							body: JSON.stringify({ confirmation, revision }),
						}),
						{ params },
					);
				return {
					owner,
					workspaceId,
					first,
					applicationId,
					provision,
					preview,
					remove,
					pool: projectRegistryPool(env),
				};
			}

			/** @see https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12 */
			it("binds JWT templates to the current verified project session and its dedicated rotation keys", async () => {
				const { first, owner, pool, preview } = await setup("jwt-templates");
				const { slug, id: projectId } = first;
				const issuer = `${env.BETTER_AUTH_URL}/api/projects/${slug}/jwt-templates/${projectId}`;
				const keys = async (id = projectId) =>
					templateKeys(new Request(issuer + "/jwks"), {
						params: Promise.resolve({ slug, projectId: id }),
					});
				const settings = async (body?: object, actor = owner.headers) => {
					const headers = new Headers(actor);
					headers.set("content-type", "application/json");
					return manageTemplates(
						new Request(
							`${env.BETTER_AUTH_URL}/api/admin/projects/${slug}/jwt-templates`,
							{
								method: body ? "PATCH" : "GET",
								headers,
								body: body ? JSON.stringify(body) : undefined,
							},
						),
						{ params: Promise.resolve({ slug }) },
					);
				};
				expect(await (await keys()).json()).toEqual({ keys: [] });
				expect((await keys(randomUUID())).status).toBe(404);
				expect((await settings(undefined, bob.headers)).status).toBe(403);
				expect(await (await settings()).json()).toMatchObject({
					kid: null,
					version: 0,
					issuer,
					audiences: [first.primaryOrigin],
					canManage: true,
				});
				const template = {
					name: "reports",
					audience: first.primaryOrigin,
					enabled: true,
					ttlSeconds: 90,
					claims: ["email", "username"],
				};
				const save = {
					version: 0,
					templates: [
						template,
						{ ...template, name: "team", claims: ["organization_id"] },
					],
					confirmProduction: true,
				};
				expect(
					(await settings({ ...save, confirmProduction: false })).status,
				).toBe(400);
				expect(
					(
						await settings({
							...save,
							templates: [{ ...template, claims: ["sub"] }],
						})
					).status,
				).toBe(400);
				expect(
					(
						await settings({
							...save,
							templates: [
								{ ...template, audience: "https://elsewhere.example" },
							],
						})
					).status,
				).toBe(400);
				const foreign = new Headers(owner.headers);
				foreign.set("origin", "https://elsewhere.example");
				expect((await settings(save, foreign)).status).toBe(403);
				expect((await settings(save, bob.headers)).status).toBe(403);
				const saved = await settings(save);
				expect(saved.status).toBe(200);
				const metadata = (await saved.json()) as { kid: string };
				expect(metadata).toMatchObject({
					version: 1,
					issuer,
					jwksUrl: issuer + "/jwks",
				});
				expect(metadata).not.toHaveProperty("privateKey");
				expect((await settings(save)).status).toBe(409);
				expect((await removalData(await preview())).blocked).not.toBeNull();
				const readKeys = async () =>
					(await (await keys()).json()) as JSONWebKeySet;
				const jwks = await readKeys();
				expect(jwks.keys).toHaveLength(1);
				expect(jwks.keys[0]).toMatchObject({
					alg: "ES256",
					use: "sig",
					kid: metadata.kid,
				});
				expect(jwks.keys[0]).not.toHaveProperty("d");
				const password = "signed-project-template-fixture";
				const tenant = await seedTenantUser(
					first,
					"jwt-user@fixture.example",
					"admin",
					password,
				);
				const login = await signInTenant(first, tenant.email, password);
				expect(login.status).toBe(200);
				const headers = new Headers({
					origin: first.primaryOrigin,
					"x-real-ip": "192.0.2.91",
					cookie: login.headers
						.getSetCookie()
						.map((value) => value.split(";", 1)[0])
						.join("; "),
				});
				const issue = async (
					body: object = { template: "reports" },
					h = headers,
					path = "jwt-templates/issue",
					signed = true,
				) => {
					const target = new URL(
						`${env.BETTER_AUTH_URL}/api/projects/${slug}/auth/${path}`,
					);
					const data = JSON.stringify(body);
					const transport = new Headers(h);
					transport.set("content-type", "application/json");
					if (signed)
						await signProxyRequest(
							transport,
							projectProxySecret(first, env),
							target,
							"POST",
							first.primaryOrigin,
							"192.0.2.91",
							new TextEncoder().encode(data),
						);
					return fetch(target, {
						method: "POST",
						headers: transport,
						body: data,
					});
				};
				expect((await issue(undefined, headers, undefined, false)).status).toBe(
					403,
				);
				expect(
					(await issue({ template: "reports", sub: "other" })).status,
				).toBe(400);
				expect((await issue({ template: "team" })).status).toBe(403);
				expect((await issue(undefined, owner.headers)).status).toBe(403);
				for (const [key, value] of [
					["origin", "https://elsewhere.example"],
					["authorization", "Bearer test"],
					["sec-fetch-site", "cross-site"],
				]) {
					const invalid = new Headers(headers);
					invalid.set(key, value);
					expect((await issue(undefined, invalid)).status).toBe(403);
				}
				const response = await issue();
				expect(response.status).toBe(200);
				expect(response.headers.get("cache-control")).toBe("no-store");
				const { jwt, expiresAt } = (await response.json()) as {
					jwt: string;
					expiresAt: string;
				};
				const validation = {
					issuer,
					audience: first.primaryOrigin,
					typ: "allauth-template+jwt",
					algorithms: ["ES256"],
					maxTokenAge: "5m",
				};
				const { payload, protectedHeader } = await jwtVerify(
					jwt,
					createLocalJWKSet(jwks),
					validation,
				);
				expect(protectedHeader.kid).toBe(metadata.kid);
				expect(payload).toMatchObject({
					sub: tenant.id,
					email: tenant.email,
					email_verified: true,
					template: "reports",
				});
				expect(Object.keys(payload).sort()).toEqual([
					"aud",
					"email",
					"email_verified",
					"exp",
					"iat",
					"iss",
					"jti",
					"sub",
					"template",
				]);
				expect(Number(payload.exp) - Number(payload.iat)).toBe(90);
				expect(Date.parse(expiresAt)).toBe(Number(payload.exp) * 1000);
				const organization = await issue(
					{ name: "Template review", slug: "template-review" },
					headers,
					"organization/create",
				);
				expect(organization.status).toBe(200);
				const { id: organizationId } = (await organization.json()) as {
					id: string;
				};
				const team = (await (await issue({ template: "team" })).json()) as {
					jwt: string;
				};
				const verifiedTeam = await jwtVerify(
					team.jwt,
					createLocalJWKSet(jwks),
					validation,
				);
				expect(verifiedTeam.payload).toMatchObject({
					template: "team",
					organization_id: organizationId,
					sub: tenant.id,
				});
				expect(verifiedTeam.payload).not.toHaveProperty("email");
				expect(
					(
						await issue(
							{ organizationId: null },
							headers,
							"organization/set-active",
						)
					).status,
				).toBe(200);
				expect((await issue({ template: "team" })).status).toBe(403);
				for (const wrong of [
					{ audience: "https://elsewhere.example" },
					{ issuer: issuer + "/other" },
					{ typ: "JWT" },
				])
					await expect(
						jwtVerify(jwt, createLocalJWKSet(jwks), {
							...validation,
							...wrong,
						}),
					).rejects.toThrow();
				const rotated = await settings({ ...save, version: 1, rotate: true });
				expect(rotated.status).toBe(200);
				const newKeys = await readKeys();
				expect(newKeys.keys).toHaveLength(2);
				expect(newKeys.keys[0].kid).not.toBe(metadata.kid);
				expect(
					(await settings({ ...save, version: 2, rotate: true })).status,
				).toBe(409);
				await jwtVerify(jwt, createLocalJWKSet(newKeys), validation);
				const second = (await (await issue()).json()) as { jwt: string };
				expect(
					(await jwtVerify(second.jwt, createLocalJWKSet(newKeys), validation))
						.protectedHeader.kid,
				).toBe(newKeys.keys[0].kid);
				await expect(
					jwtVerify(second.jwt, createLocalJWKSet(jwks), validation),
				).rejects.toThrow();
				await pool.query(
					`UPDATE "${checkedProjectSchema(first.schemaName)}"."allauthJwtTemplateSettings" SET "previousUntil"=now()-interval '1 second'`,
				);
				expect((await readKeys()).keys).toHaveLength(1);
				expect(
					(
						await settings({
							...save,
							version: 2,
							templates: [{ ...template, enabled: false }],
						})
					).status,
				).toBe(200);
				expect((await issue()).status).toBe(403);
				expect((await settings({ ...save, version: 3 })).status).toBe(200);
				expect((await issue()).status).toBe(200);
				expect((await issue({}, headers, "sign-out")).status).toBe(200);
				expect((await issue()).status).toBe(403);
			}, 30000);

			/** @see ../../../../docs/content/docs/integrations/allauth-registration.mdx */
			it("restricts registration decisions to the current workspace and retains active grants", async () => {
				const { owner, first, pool, preview, remove } = await setup(
					"registration-review",
				);
				const initial = await removalData(await preview());
				const slug = first.slug;
				const context = { params: Promise.resolve({ slug }) };
				const url = `http://localhost:3000/api/admin/projects/${slug}/registration`;
				const list = (headers: Headers) =>
					registrationList(new Request(url, { headers }), context);
				const invite = { action: "invite", email: "invited@example.com" };
				const change = (headers: Headers, body: object = invite) =>
					registrationReview(
						new Request(url, {
							method: "POST",
							headers: {
								...Object.fromEntries(headers),
								"content-type": "application/json",
							},
							body: JSON.stringify(body),
						}),
						context,
					);
				expect((await change(owner.headers)).status).toBe(409);
				await authPolicyRepository(pool).update(
					first.id,
					0,
					{
						...defaultAuthPolicy,
						registration: {
							mode: "invite-only",
							allow: [],
							deny: [],
							blockDisposable: false,
							blockAliases: false,
						},
					},
					owner.principal.user.id,
				);
				const foreign = new Headers(owner.headers);
				foreign.set("origin", "https://foreign.example");
				expect((await change(foreign)).status).toBe(403);
				expect((await list(bob.headers)).status).toBe(403);
				expect((await change(bob.headers)).status).toBe(403);
				expect((await change(owner.headers)).status).toBe(200);
				const { items } = (await (await list(owner.headers)).json()) as {
					items: [{ id: string }];
				};
				expect(items).toEqual([
					expect.objectContaining({
						email: invite.email,
						status: "invited",
						version: 1,
					}),
				]);
				expect((await remove(initial.revision)).status).toBe(409);
				const revoke = { action: "revoke", id: items[0].id, version: 1 };
				expect((await change(owner.headers, revoke)).status).toBe(200);
				expect((await change(owner.headers, revoke)).status).toBe(409);
				expect(await (await list(owner.headers)).json()).toEqual({
					items: [],
					more: false,
				});
			}, 30000);

			/** @see ../../app/api/health/route.ts */
			it("protects each explicitly deployed environment even after a clean removal preview", async () => {
				const { owner, workspaceId, first, applicationId, provision } =
					await setup("deployed-empty");
				const second = await provision("development", applicationId);
				const target = { workspaceId, applicationId };
				const preview = (extra: Record<string, string>) =>
					previewApplicationRemoval(owner.principal, target, {
						...env,
						...extra,
					});
				const initial = await preview({});
				expect(initial.blocked).toBeNull();
				const approval = {
					confirmation: "Example",
					revision: initial.revision,
				};
				for (const [name, value] of [
					["PRODUCTION_REVISIONS", JSON.stringify({ [first.id]: 0 })],
					["DEVELOPMENT_REVISIONS", JSON.stringify({ [second.id]: 0 })],
					["PRODUCTION_AGENT_BRIDGE_IDS", first.id],
					["DEVELOPMENT_AGENT_BRIDGE_IDS", `${randomUUID()}, ${second.id}`],
					["PROTECTED_REVISIONS", JSON.stringify({ [second.id]: 1 })],
					["PROTECTED_AGENT_BRIDGE_IDS", second.id],
					["INTERNAL_ID", first.id],
					["AGENT_BRIDGE_ID", second.id],
					["DEVELOPMENT_REVISIONS", "{invalid"],
					["PRODUCTION_AGENT_BRIDGE_IDS", "invalid"],
				] as const) {
					const selection = { [`ALLAUTH_PROJECT_ENGINE_${name}`]: value };
					expect((await preview(selection)).blocked, name).toBeTruthy();
					await expect(
						removeUnusedApplication(owner.principal, target, approval, {
							...env,
							...selection,
						}),
					).rejects.toMatchObject({ statusCode: 409 });
				}
				const other = {
					ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({
						[randomUUID()]: 0,
					}),
				};
				expect((await preview(other)).blocked).toBeNull();
				await removeUnusedApplication(owner.principal, target, approval, {
					...env,
					...other,
				});
			}, 30000);

			/** @see ../../../../docs/content/docs/integrations/allauth-managed-organizations.mdx */
			it("requires a dedicated live credential for managed writes and protects the provisioned realm from removal", async () => {
				const {
					owner,
					first,
					applicationId,
					provision,
					preview,
					remove,
					pool,
				} = await setup("managed-scope");
				const second = await provision("development", applicationId);
				const initial = await removalData(await preview());
				expect(initial.blocked).toBeNull();
				const issue = async (scope?: "organizations:manage") => {
					const headers = new Headers(owner.headers);
					headers.set("content-type", "application/json");
					const response = await issueBackendCredential(
						new Request(
							`${env.BETTER_AUTH_URL}/api/admin/projects/${first.slug}/backend-credentials`,
							{
								method: "POST",
								headers,
								body: JSON.stringify({ name: "Test worker", scope }),
							},
						),
						{ params: Promise.resolve({ slug: first.slug }) },
					);
					expect(response.status).toBe(201);
					const result = (await response.json()) as {
						credential: { id: string; scope: string };
						key: string;
					};
					expect(result.credential.scope).toBe(scope ?? "directory:read");
					return result;
				};
				const reader = await issue();
				const writer = await issue("organizations:manage");
				const credentials = backendCredentialRepository(pool);
				await expect(
					credentials.authorize(
						first.id,
						new Headers({ "allauth-backend-key": writer.key }),
					),
				).rejects.toMatchObject({ statusCode: 401 });
				const user = await seedTenantUser(
					first,
					"managed@fixture.example",
					"user",
				);
				const create = (project: Project, key: string) =>
					fetch(
						`${env.BETTER_AUTH_URL}/api/projects/${project.slug}/auth/managed-organizations`,
						{
							method: "POST",
							headers: {
								"content-type": "application/json",
								"allauth-backend-key": key,
							},
							body: JSON.stringify({
								action: "create",
								externalId: "managed-space",
								name: "Managed space",
								slug: "managed-space",
								ownerId: user.id,
								joinPolicy: "restricted",
							}),
						},
					);
				expect((await create(first, reader.key)).status).toBe(401);
				expect((await create(second, writer.key)).status).toBe(401);
				const created = await create(first, writer.key);
				expect(created.status).toBe(201);
				expect(await created.json()).toMatchObject({
					organization: { externalId: "managed-space" },
				});
				expect((await create(first, writer.key)).status).toBe(200);
				await credentials.revoke(first.id, writer.credential.id);
				expect((await create(first, writer.key)).status).toBe(401);
				expect((await remove(initial.revision)).status).toBe(409);
			}, 30000);

			/** @see ../../../../docs/content/docs/integrations/allauth-managed-organizations.mdx */
			/** @see ../../migrations/035-agent-task-consent.sql */
			it("recognizes the task ledger and retirement function but blocks a configured machine realm", async () => {
				const { first, pool, preview, remove } =
					await setup("remove-task-ready");
				const schema = checkedProjectSchema(first.schemaName);
				const installed = await pool.query(
					"SELECT to_regclass($1) IS NOT NULL AS tasks, to_regprocedure($2) IS NOT NULL AS retirement",
					[
						`"${schema}"."allauthAgentTask"`,
						`"${schema}".allauth_retire_agent_tasks()`,
					],
				);
				expect(installed.rows[0]).toEqual({ tasks: true, retirement: true });
				const initial = await removalData(await preview());
				expect(initial.blocked).toBeNull();
				await pool.query(
					`INSERT INTO "${schema}"."allauthMachinePolicy" (enabled) VALUES (true)`,
				);
				expect((await remove(initial.revision)).status).toBe(409);
			}, 30000);

			it("recognizes the managed organization tables and guard functions on an unused application", async () => {
				const { first, preview, remove, pool } =
					await setup("remove-org-ready");
				const schema = checkedProjectSchema(first.schemaName);
				const installed = await pool.query(
					`SELECT to_regclass($1) IS NOT NULL AS managed,
						to_regclass($2) IS NOT NULL AS exclusions,
						to_regprocedure($3) IS NOT NULL AS protected,
						to_regprocedure($4) IS NOT NULL AS enterprise,
						to_regprocedure($5) IS NOT NULL AS redaction`,
					[
						`"${schema}"."allauthManagedOrganization"`,
						`"${schema}"."allauthManagedOrganizationExclusion"`,
						`"${schema}".allauth_guard_managed_organization_write()`,
						`"${schema}".allauth_guard_managed_organization_enterprise()`,
						`"${schema}".allauth_operator_event_type(text)`,
					],
				);
				expect(installed.rows[0]).toEqual({
					managed: true,
					exclusions: true,
					protected: true,
					enterprise: true,
					redaction: true,
				});
				const initial = await removalData(await preview());
				expect(initial.blocked).toBeNull();
				expect((await remove(initial.revision)).status).toBe(200);
				expect(
					(
						await pool.query("SELECT 1 FROM pg_namespace WHERE nspname=$1", [
							schema,
						])
					).rowCount,
				).toBe(0);
			}, 30000);

			it("requires actual current ownership, same-origin confirmation and the exact environment set", async () => {
				const {
					owner,
					workspaceId,
					applicationId,
					first,
					provision,
					preview,
					remove,
					pool,
				} = await setup("remove-empty");
				expect((await preview(new Headers())).status).toBe(401);
				expect((await preview(global.headers)).status).toBe(403);
				await pool.query(
					`INSERT INTO public."allauthWorkspaceMember" (id, "workspaceId", "userId", role) VALUES ($1,$2,$3,'admin')`,
					[randomUUID(), workspaceId, bob.principal.user.id],
				);
				expect((await preview(bob.headers)).status).toBe(403);
				const initial = await removalData(await preview());
				expect(initial).toMatchObject({
					name: "Example",
					blocked: null,
					environments: [{ slug: first.slug }],
				});
				const foreign = new Headers(owner.headers);
				foreign.set("origin", "https://other.fixture.example");
				expect(
					(await remove(initial.revision, "Example", foreign)).status,
				).toBe(403);
				expect(
					(await remove(initial.revision, "Example", global.headers)).status,
				).toBe(403);
				expect((await remove(initial.revision, "example")).status).toBe(409);
				const second = await provision("development", applicationId);
				expect((await remove(initial.revision)).status).toBe(409);
				const pair = await removalData(await preview());
				expect(pair.blocked).toBeNull();
				expect(pair.environments).toHaveLength(2);
				expect((await remove(pair.revision)).status).toBe(200);
				expect((await preview()).status).toBe(404);
				for (const project of [first, second]) {
					expect(
						(
							await pool.query("SELECT 1 FROM pg_namespace WHERE nspname=$1", [
								project.schemaName,
							])
						).rowCount,
					).toBe(0);
					expect(
						(
							await pool.query(
								'SELECT 1 FROM public."oauthClient" WHERE "clientId"=$1',
								[project.brokerClientId],
							)
						).rowCount,
					).toBe(0);
				}
				expect(
					(
						await pool.query(
							`SELECT 1 FROM public."allauthEvent" WHERE type='application.removed' AND "targetId"=$1`,
							[applicationId],
						)
					).rowCount,
				).toBe(1);
				expect(
					(await getWorkspace(owner.principal, workspaceId, env)).workspace
						.applicationCount,
				).toBe(0);
				await expect(provision("production")).rejects.toMatchObject({
					statusCode: 409,
				});
				await deleteWorkspace(owner.principal, workspaceId, env);
			}, 30000);

			it("keeps both environments when either has data or a setting, even after a clear preview", async () => {
				const { applicationId, first, provision, preview, remove, pool } =
					await setup("remove-used");
				const dev = await provision("development", applicationId);
				const initial = await removalData(await preview());
				await pool.query(
					`INSERT INTO public."allauthAuthConfiguration" (id,policy,version,"updatedBy") VALUES ($1,'{}',1,'fixture')`,
					[dev.id],
				);
				expect((await remove(initial.revision)).status).toBe(409);
				await pool.query(
					'DELETE FROM public."allauthAuthConfiguration" WHERE id=$1',
					[dev.id],
				);
				await seedTenantUser(first, "kept@fixture.example", "user");
				expect((await removalData(await preview())).blocked).toContain(
					"Production",
				);
				expect((await remove(initial.revision)).status).toBe(409);
				expect(
					(
						await pool.query(
							`SELECT 1 FROM "${checkedProjectSchema(first.schemaName)}"."user"`,
						)
					).rowCount,
				).toBe(1);
				expect(
					(
						await pool.query(
							'SELECT 1 FROM public."allauthProject" WHERE "applicationId"=$1',
							[applicationId],
						)
					).rowCount,
				).toBe(2);
			}, 30000);

			it("protects active report grants while allowing unused environments after revocation", async () => {
				const { first, pool, workspaceId, preview, remove } =
					await setup("remove-reports");
				const initial = await removalData(await preview());
				expect(initial.blocked).toBeNull();
				const seat = randomUUID();
				await pool.query(
					`INSERT INTO public."allauthWorkspaceMember" (id,"workspaceId","userId",role) VALUES ($1,$2,$3,'member')`,
					[seat, workspaceId, bob.principal.user.id],
				);
				await pool.query(
					`INSERT INTO public."allauthWorkspaceReportGrant" ("memberId","projectId",analytics,audit,revision) VALUES ($1,$2,true,false,$3)`,
					[seat, first.id, randomUUID()],
				);
				expect((await removalData(await preview())).blocked).toContain(
					"Production",
				);
				expect((await remove(initial.revision)).status).toBe(409);
				await pool.query(
					'DELETE FROM public."allauthWorkspaceMember" WHERE id=$1',
					[seat],
				);
				expect((await removalData(await preview())).blocked).toBeNull();
			});

			it("keeps busy, integrated and unknown realms intact", async () => {
				const { first, pool, preview, remove } = await setup("remove-busy");
				const initial = await removalData(await preview());
				const other = new Pool({
					connectionString: String(env.DATABASE_URL),
					max: 1,
				});
				const connection = await other.connect();
				try {
					await connection.query("BEGIN");
					await connection.query(
						`LOCK TABLE "${checkedProjectSchema(first.schemaName)}"."allauthEvent" IN ROW EXCLUSIVE MODE`,
					);
					expect((await remove(initial.revision)).status).toBe(409);
				} finally {
					await connection.query("ROLLBACK");
					connection.release();
					await other.end();
				}
				await pool.query(
					`INSERT INTO public."allauthTenantIntegration" ("projectId",version,settings,credentials,"updatedBy") VALUES ($1,1,'{}','fixture','fixture')`,
					[first.id],
				);
				expect((await remove(initial.revision)).status).toBe(409);
				await pool.query(
					'DELETE FROM public."allauthTenantIntegration" WHERE "projectId"=$1',
					[first.id],
				);
				for (const table of ['"allauthServicePolicy"', "oauth_integration"]) {
					await pool.query(
						`INSERT INTO public.${table} ("realmId",version,policy) VALUES ($1,1,'{}')`,
						[first.id],
					);
					expect((await remove(initial.revision)).status).toBe(409);
					await pool.query(`DELETE FROM public.${table} WHERE "realmId"=$1`, [
						first.id,
					]);
				}
				const schema = checkedProjectSchema(first.schemaName);
				await pool.query(
					`INSERT INTO "${schema}"."allauthDelivery" (id,channel,provider,recipient,status) VALUES ('event','sms','twilio','***1234','failed')`,
				);
				expect((await remove(initial.revision)).status).toBe(409);
				await pool.query(`DELETE FROM "${schema}"."allauthDelivery"`);
				await pool.query(
					`CREATE TABLE "${checkedProjectSchema(first.schemaName)}"."futureData" (id int)`,
				);
				expect((await remove(initial.revision)).status).toBe(409);
				expect((await getProject(first.slug, env)).id).toBe(first.id);
			}, 30000);

			it("ignores only console read counters while protecting sign-in attempts, writes and unknown traffic", async ({
				onTestFinished,
			}) => {
				const { first, preview, remove } = await setup("remove-browsed");
				const pool = new Pool({
					connectionString: String(env.DATABASE_URL),
					max: 1,
					options: projectEngineWriterConnectionOptions(first.id, {
						writer: "allauth",
						revision: 1,
					}),
				});
				onTestFinished(() => pool.end());
				const table = `"${checkedProjectSchema(first.schemaName)}"."rateLimit"`;
				const counter = (value: string) =>
					pool.query(
						`INSERT INTO ${table} (id,"key",count,"lastRequest") VALUES ($1,$2,1,12345)`,
						[randomUUID(), value],
					);
				await counter("192.0.2.2|/control/overview");
				await counter("no-trusted-ip|/control/logs/delivery");
				await counter(
					"2001:0db8:0000:0000:0000:0000:0000:0000|/control/analytics",
				);
				const clear = await removalData(await preview());
				expect(clear.blocked).toBeNull();
				for (const key of [
					"192.0.2.2|/sign-in/email",
					"192.0.2.2|/control/security/update",
					"192.0.2.2|/control/logs/future",
					"custom|/control/overview",
					"192.0.2.2|/sign-up/email|/control/logs",
				]) {
					await counter(key);
					expect((await remove(clear.revision)).status).toBe(409);
					await pool.query(`DELETE FROM ${table} WHERE "key"=$1`, [key]);
				}
				expect((await remove(clear.revision)).status).toBe(200);
			}, 30000);

			it("keeps unrecognized migration history and externally dependent data", async () => {
				const { first, pool, preview, remove } =
					await setup("remove-extension");
				const initial = await removalData(await preview());
				const schema = checkedProjectSchema(first.schemaName);
				await pool.query(
					`INSERT INTO "${schema}"."allauthMigrations" (name,checksum) VALUES ('extra','fixture')`,
				);
				expect((await removalData(await preview())).blocked).toBeTruthy();
				await pool.query(
					`DELETE FROM "${schema}"."allauthMigrations" WHERE name='extra'`,
				);
				await pool.query(
					'CREATE TABLE public.fixture_external ("projectId" TEXT REFERENCES public."allauthProject"(id) ON DELETE CASCADE)',
				);
				try {
					await pool.query("INSERT INTO public.fixture_external VALUES ($1)", [
						first.id,
					]);
					expect((await remove(initial.revision)).status).toBe(409);
					expect(
						(await pool.query("SELECT * FROM public.fixture_external"))
							.rowCount,
					).toBe(1);
				} finally {
					await pool.query("DROP TABLE public.fixture_external");
				}
			}, 30000);

			it("rolls back schema, client and slug retirement on audit failure and accepts untouched migration branding", async () => {
				const { first, applicationId, workspaceId, preview, remove, pool } =
					await setup("remove-rollback");
				const { defaultApplicationBranding } = await import(
					"../branding/validation"
				);
				await pool.query(
					'INSERT INTO public."allauthApplicationBranding" ("applicationId","workspaceId",branding) VALUES ($1,$2,$3)',
					[applicationId, workspaceId, defaultApplicationBranding(first.name)],
				);
				const initial = await removalData(await preview());
				expect(initial.blocked).toBeNull();
				await pool.query(`CREATE FUNCTION public.reject_removal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$;
					CREATE TRIGGER reject_removal BEFORE INSERT ON public."allauthEvent" FOR EACH ROW WHEN (NEW.type='application.removed') EXECUTE FUNCTION public.reject_removal()`);
				try {
					expect((await remove(initial.revision)).status).toBe(500);
				} finally {
					await pool.query(
						'DROP TRIGGER reject_removal ON public."allauthEvent"; DROP FUNCTION public.reject_removal()',
					);
				}
				expect((await removalData(await preview())).blocked).toBeNull();
				expect((await remove(initial.revision)).status).toBe(200);
				expect(
					(
						await pool.query(
							'SELECT 1 FROM public."allauthApplicationBranding" WHERE "applicationId"=$1',
							[applicationId],
						)
					).rowCount,
				).toBe(0);
			}, 30000);
		});
	},
);
