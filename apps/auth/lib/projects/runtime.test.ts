import type { Pool } from "pg";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { defaultStoredAuthPolicy } from "../auth-policy/policy";
import type { AuthEnvironment } from "../configuration";
import { projectEmailAliasVariable } from "../project-email-alias-config";
import { platformWorkspaceId } from "../workspaces/types";
import type { createOwnedProjectRuntimeCandidate } from "./owned-project-runtime-factory";
import { verifyProjectEngineReadiness } from "./project-engine-internal-readiness";
import type { Project } from "./registry";
import * as projectRuntime from "./runtime";
import {
	closeProjectInstances,
	withHostedProjectAuthEngine,
	withProjectAuthEngine,
} from "./runtime";

const fixture = vi.hoisted(() => {
	return {
		getProject: vi.fn(),
		readOAuth: vi.fn(async () => ({ version: 0 })),
		readAuthPolicy: vi.fn(),
		resolveHostedBinding: vi.fn(),
		admitted: { writer: "legacy" as "legacy" | "allauth", revision: 0 },
		readGoogleProvider: vi.fn(async () => ({
			version: 0,
			enabled: false,
			clientId: "",
			encryptedClientSecret: "",
			updatedAt: null as string | null,
		})),
		createOwned: vi.fn(
			async (
				_options: Parameters<typeof createOwnedProjectRuntimeCandidate>[0],
			) => ({
				dispatch: async () => new Response(null, { status: 202 }),
			}),
		),
		end: vi.fn(async () => {}),
	};
});
vi.mock("../project-providers/repository", () => ({
	readGoogleProvider: fixture.readGoogleProvider,
	googleProviderCredentials: async (stored: {
		enabled: boolean;
		clientId: string;
	}) =>
		stored.enabled
			? { clientId: stored.clientId, clientSecret: "fixture-direct-secret" }
			: undefined,
}));
vi.mock("../managed/oauth-storage", () => ({ readOAuth: fixture.readOAuth }));
vi.mock("../auth-policy/storage", () => ({
	readAuthPolicy: fixture.readAuthPolicy,
}));
vi.mock("../domains/hosting", () => ({
	resolveHostedBinding: fixture.resolveHostedBinding,
}));
vi.mock("./project-engine-writer-lease", async (original) => {
	const implementation =
		await original<typeof import("./project-engine-writer-lease")>();
	return {
		...implementation,
		createProjectEngineWriterLease: vi.fn(() => ({
			withCurrent: async (
				work: (lease: typeof fixture.admitted) => Promise<unknown>,
			) => work({ ...fixture.admitted }),
		})),
	};
});
vi.mock("./owned-project-runtime-factory", () => ({
	createOwnedProjectRuntimeCandidate: fixture.createOwned,
}));
vi.mock("./registry", () => ({
	getProject: fixture.getProject,
	projectRegistryPool: () => ({}),
	projectBrokerSecret: async () => "fixture-broker-secret",
}));
vi.mock("../auth-environment", () => ({
	getAuthEnvironment: async () => ({}),
}));
vi.mock("pg", () => ({
	Pool: vi.fn(function fixturePool() {
		return { on: vi.fn(), end: fixture.end };
	}),
}));

const environment: AuthEnvironment = {
	BETTER_AUTH_URL: "https://allauth.example",
	BETTER_AUTH_SECRET: "fixture-runtime-auth-secret-longer-than-thirty-two",
	SCIM_CREDENTIAL_HASH_SECRET:
		"fixture-runtime-scim-secret-longer-than-thirty-two",
	DATABASE_URL: "postgres://fixture:fixture@127.0.0.1:1/never-connected",
};
const project = (): Project => ({
	id: "01234567-89ab-4def-8123-456789abcdef",
	slug: "fixture-app",
	name: "Fixture App",
	schemaName: "allauth_project_0123456789ab4def8123456789abcdef",
	applicationId: "fixture-application",
	workspaceId: "7046c686-3816-42ae-82e3-ad71b96d3282",
	environment: "production",
	primaryOrigin: "https://app.example",
	origins: ["https://app.example"],
	brokerClientId: "fixture-broker",
	brokerSecret: "fixture-encrypted",
	proxyVersion: "old-proxy-version",
	createdBy: "fixture-owner",
	createdAt: new Date(),
	updatedAt: new Date(),
});
afterEach(async () => {
	await closeProjectInstances();
	fixture.admitted = { writer: "legacy", revision: 0 };
	vi.clearAllMocks();
});

function createdProject(): Project {
	return {
		...project(),
		projectEngineNativeFromCreation: true,
		projectEngineFenced: true,
	};
}
describe("project runtime transport rotation", () => {
	beforeEach(() => {
		fixture.admitted = { writer: "allauth", revision: 1 };
	});
	it("rebuilds after a managed OAuth policy change and reuses a stable version", async () => {
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.readOAuth
			.mockResolvedValueOnce({ version: 0 })
			.mockResolvedValueOnce({ version: 1 })
			.mockResolvedValueOnce({ version: 1 });
		const resolve = () =>
			withProjectAuthEngine(
				current.slug,
				async ({ engine }) => engine,
				environment,
			);
		const first = await resolve();
		const rebuilt = await resolve();
		expect(rebuilt).not.toBe(first);
		expect(await resolve()).toBe(rebuilt);
		expect(fixture.readOAuth).toHaveBeenCalledWith(
			expect.anything(),
			current.id,
		);
	});
	it("rebuilds origin trust and RP options when registry origins change without policy or credential rotation", async () => {
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		const first = createdProject(),
			changed = {
				...first,
				primaryOrigin: "https://staging.example",
				origins: ["https://staging.example", "http://localhost:5100"],
			};
		fixture.getProject
			.mockResolvedValueOnce(first)
			.mockResolvedValueOnce(changed)
			.mockResolvedValueOnce({
				...changed,
				origins: [...changed.origins].reverse(),
			});
		let original: unknown, rebuilt: unknown;
		await withProjectAuthEngine(
			first.slug,
			async ({ engine: instance }) => {
				original = instance;
			},
			environment,
		);
		await withProjectAuthEngine(
			first.slug,
			async ({ engine: instance }) => {
				rebuilt = instance;
				expect(instance).not.toBe(original);
			},
			environment,
		);
		await withProjectAuthEngine(
			first.slug,
			async ({ engine: instance }) => {
				expect(instance).toBe(rebuilt);
			},
			environment,
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
		expect(fixture.createOwned.mock.calls[1]?.[0].project).toMatchObject({
			primaryOrigin: changed.primaryOrigin,
			origins: changed.origins,
		});
	});
	it("uses each request's fresh registry version without rebuilding the native auth instance or pool", async () => {
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		const first = createdProject();
		const rotated = {
			...first,
			proxyVersion: "rotated-proxy-version",
			updatedAt: new Date(Date.now() + 1),
		};
		fixture.getProject
			.mockResolvedValueOnce(first)
			.mockResolvedValueOnce(rotated);
		let original: unknown;
		await withProjectAuthEngine(
			first.slug,
			async ({ engine: instance }, _env, current) => {
				original = instance;
				expect(current.proxyVersion).toBe("old-proxy-version");
			},
			environment,
		);
		await withProjectAuthEngine(
			first.slug,
			async ({ engine: instance }, _env, current) => {
				expect(instance).toBe(original);
				expect(current.proxyVersion).toBe("rotated-proxy-version");
				expect(current).toBe(rotated);
			},
			environment,
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(1);
		expect(fixture.getProject).toHaveBeenCalledTimes(2);
		expect(fixture.end).not.toHaveBeenCalled();
	});
	it("rebuilds the native instance in the same process when only its stored policy version changes", async () => {
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		const initial = defaultStoredAuthPolicy();
		const changed = {
			version: 1,
			policy: {
				...initial.policy,
				signUpEnabled: false,
				sessionExpiresInSeconds: 1800,
				passwordPolicy: {
					...initial.policy.passwordPolicy,
					minLength: 6,
					requireNumber: true,
				},
			},
			updatedAt: new Date().toISOString(),
		};
		fixture.readAuthPolicy
			.mockResolvedValueOnce(initial)
			.mockResolvedValueOnce(changed)
			.mockResolvedValueOnce(changed);
		let original: unknown;
		let rebuilt: unknown;
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				original = instance;
			},
			environment,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				rebuilt = instance;
				expect(instance).not.toBe(original);
			},
			environment,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).toBe(rebuilt);
			},
			environment,
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
		expect(fixture.createOwned.mock.calls[1]?.[0].policy).toEqual(
			changed.policy,
		);
	});
	it("rebuilds only this environment's native provider when its credential settings version changes", async () => {
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.readGoogleProvider
			.mockResolvedValueOnce({
				version: 0,
				enabled: false,
				clientId: "",
				encryptedClientSecret: "",
				updatedAt: null,
			})
			.mockResolvedValue({
				version: 1,
				enabled: true,
				clientId: "tenant.apps.googleusercontent.com",
				encryptedClientSecret: "fixture-encrypted",
				updatedAt: new Date().toISOString(),
			});
		let previous: unknown;
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				previous = instance;
			},
			environment,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).not.toBe(previous);
			},
			environment,
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
	});
});

describe("Apple runtime isolation", () => {
	beforeEach(() => {
		fixture.admitted = { writer: "allauth", revision: 1 };
	});
	it("rebuilds only when this exact environment's Apple signing configuration changes", async () => {
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.readGoogleProvider.mockResolvedValue({
			version: 0,
			enabled: false,
			clientId: "",
			encryptedClientSecret: "",
			updatedAt: null,
		});
		const provider = {
			clientId: "com.fixture.web",
			teamId: "TEAM123456",
			keyId: "KEY1234567",
			privateKey: `-----BEGIN PRIVATE KEY-----\n${"A".repeat(100)}\n-----END PRIVATE KEY-----`,
		};
		const configured = {
			...environment,
			ALLAUTH_PROJECT_APPLE_PROVIDERS: JSON.stringify({
				[current.slug]: provider,
			}),
		};
		let original: unknown;
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				original = instance;
			},
			configured,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).toBe(original);
			},
			{
				...configured,
				ALLAUTH_PROJECT_APPLE_PROVIDERS: JSON.stringify({
					[current.slug]: provider,
					"another-environment": { ...provider, keyId: "OTHER12345" },
				}),
			},
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).not.toBe(original);
			},
			{
				...configured,
				ALLAUTH_PROJECT_APPLE_PROVIDERS: JSON.stringify({
					[current.slug]: { ...provider, keyId: "OTHER12345" },
				}),
			},
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
	});
});

describe("Microsoft runtime isolation", () => {
	beforeEach(() => {
		fixture.admitted = { writer: "allauth", revision: 1 };
	});
	it("rebuilds only when this exact environment's Microsoft credentials or account restriction changes", async () => {
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.readGoogleProvider.mockResolvedValue({
			version: 0,
			enabled: false,
			clientId: "",
			encryptedClientSecret: "",
			updatedAt: null,
		});
		const provider = {
			clientId: "7fa3f49c-1fa6-43df-8e2c-b3aff4bd9d0e",
			clientSecret: "fixture-microsoft-private-secret",
			tenantId: "common",
		};
		const configured = {
			...environment,
			ALLAUTH_PROJECT_MICROSOFT_PROVIDERS: JSON.stringify({
				[current.slug]: provider,
			}),
		};
		let original: unknown;
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				original = instance;
			},
			configured,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).toBe(original);
			},
			{
				...configured,
				ALLAUTH_PROJECT_MICROSOFT_PROVIDERS: JSON.stringify({
					[current.slug]: provider,
					"another-environment": {
						...provider,
						clientSecret: "another-private-secret",
					},
				}),
			},
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).not.toBe(original);
			},
			{
				...configured,
				ALLAUTH_PROJECT_MICROSOFT_PROVIDERS: JSON.stringify({
					[current.slug]: { ...provider, tenantId: "organizations" },
				}),
			},
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
	});
});

describe("native passkey policy cache isolation", () => {
	it("rebuilds for only this immutable environment's signing policy and keeps its capability scoped", async () => {
		fixture.admitted = { writer: "allauth", revision: 1 };
		const current = createdProject();
		fixture.getProject.mockResolvedValue(current);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.readGoogleProvider.mockResolvedValue({
			version: 0,
			enabled: false,
			clientId: "",
			encryptedClientSecret: "",
			updatedAt: null,
		});
		const native = {
			enabled: true,
			projectId: current.id,
			environment: current.environment,
			rpOrigin: current.primaryOrigin,
			ios: { teamId: "TESTTEAM01", bundleId: "com.nativeapp.mobile" },
			android: [],
		};
		const configured = {
			...environment,
			ALLAUTH_PROJECT_NATIVE_PASSKEYS: JSON.stringify({
				[current.slug]: native,
			}),
		};
		let first: unknown;
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				first = instance;
			},
			configured,
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).toBe(first);
			},
			{
				...configured,
				ALLAUTH_PROJECT_NATIVE_PASSKEYS: JSON.stringify({
					[current.slug]: native,
					another: { enabled: true },
				}),
			},
		);
		await withProjectAuthEngine(
			current.slug,
			async ({ engine: instance }) => {
				expect(instance).not.toBe(first);
			},
			{
				...configured,
				ALLAUTH_PROJECT_NATIVE_PASSKEYS: JSON.stringify({
					[current.slug]: {
						...native,
						ios: { ...native.ios, teamId: "OTHER12345" },
					},
				}),
			},
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
	});
});

describe("protected internal project writer selection", () => {
	it("rebuilds the active candidate when the project's configured aliases change", async () => {
		const id = "8d0da368-94b3-4897-988e-39c320a3e852";
		const internal: Project = {
			...project(),
			id,
			schemaName: `allauth_project_${id.replaceAll("-", "")}`,
			workspaceId: platformWorkspaceId,
			environment: "development",
		};
		const aliasSetting = projectEmailAliasVariable(internal.slug);
		const selected = {
			...environment,
			ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id,
			[aliasSetting]: '{"old@example.test":"first-fixture-user"}',
		};
		fixture.getProject.mockResolvedValue(internal);
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		fixture.admitted = { writer: "allauth", revision: 1 };
		const engine = (env: AuthEnvironment) =>
			withProjectAuthEngine(internal.slug, async ({ engine }) => engine, env);
		const initial = await engine(selected);
		expect(await engine({ ...selected })).toBe(initial);
		const updated = await engine({
			...selected,
			[aliasSetting]: '{"old@example.test":"second-fixture-user"}',
		});
		expect(updated).not.toBe(initial);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
	});

	it("selects the exact development realm and its verified hosted transport, then stops serving after rollback", async () => {
		const id = "8d0da368-94b3-4897-988e-39c320a3e852";
		const internal: Project = {
			...project(),
			id,
			schemaName: `allauth_project_${id.replaceAll("-", "")}`,
			workspaceId: platformWorkspaceId,
			environment: "development",
		};
		const selected = { ...environment, ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id };
		fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
		const dispatch = (realm: Project, settings: AuthEnvironment) => {
			fixture.getProject.mockResolvedValueOnce(realm);
			return withProjectAuthEngine(
				realm.slug,
				({ engine }) =>
					engine.dispatch(new Request("https://allauth.example/request")),
				settings,
			);
		};
		await expect(dispatch(internal, environment)).rejects.toThrow(
			"The project writer is unavailable.",
		);
		await expect(dispatch(internal, selected)).rejects.toThrow(
			"The project writer is unavailable.",
		);
		fixture.admitted = { writer: "allauth", revision: 1 };
		expect((await dispatch(internal, selected)).status).toBe(202);
		const hostname = "accounts.internal.fixture.example";
		const hosted = await withHostedProjectAuthEngine(
			internal,
			hostname,
			(engine) =>
				engine.dispatch(
					new Request(`https://${hostname}/api/auth/get-session`),
				),
			selected,
		);
		expect(hosted.status).toBe(202);
		await expect(dispatch(internal, environment)).rejects.toThrow(
			"The project writer is unavailable.",
		);
		for (const rejected of [
			{ ...internal, workspaceId: project().workspaceId },
			{ ...internal, environment: "production" as const },
			{ ...internal, schemaName: project().schemaName },
			{ ...internal, id: "0953c4f5-a783-4e91-9055-a05ead278cd0" },
		])
			await expect(dispatch(rejected, selected)).rejects.toThrow(
				"The project writer is unavailable.",
			);
		await expect(
			dispatch(internal, {
				...selected,
				ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: `${id},*`,
			}),
		).rejects.toThrow("The project writer is unavailable.");
		fixture.admitted = { writer: "legacy", revision: 2 };
		await expect(dispatch(internal, selected)).rejects.toThrow(
			"The project writer is unavailable.",
		);
		await expect(dispatch(internal, environment)).rejects.toThrow(
			"The project writer is unavailable.",
		);
		expect(fixture.createOwned).toHaveBeenCalledTimes(2);
		expect(fixture.createOwned.mock.calls[0]?.[0]).toMatchObject({
			project: { id, workspaceId: platformWorkspaceId },
			transport: { kind: "direct" },
		});
		expect(fixture.createOwned.mock.calls[1]?.[0]).toMatchObject({
			project: { id, workspaceId: platformWorkspaceId },
			transport: { kind: "hosted", origin: `https://${hostname}` },
		});
	});
});

it("uses the production writer only for the registered immutable project and rejects a stale replica", async () => {
	const id = "0953c4f5-a783-4e91-9055-a05ead278cd0";
	const production: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		projectEngineFenced: true,
	};
	const siblingId = "8d0da368-94b3-4897-988e-39c320a3e852";
	const sibling: Project = {
		...production,
		id: siblingId,
		slug: "fixture-sibling",
		schemaName: `allauth_project_${siblingId.replaceAll("-", "")}`,
		projectEngineFenced: false,
	};
	const selected = {
		...environment,
		ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({ [id]: 0 }),
	};
	const otherSelection = {
		...environment,
		ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({
			[sibling.id]: 0,
		}),
	};
	const hostname = "accounts.production.fixture.example";
	fixture.getProject.mockImplementation(async (slug: string) =>
		slug === production.slug ? production : sibling,
	);
	fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
	const direct = (realm: Project, env: AuthEnvironment) =>
		withProjectAuthEngine(
			realm.slug,
			({ engine }) =>
				engine.dispatch(new Request("https://allauth.example/request")),
			env,
		);
	const hosted = (env: AuthEnvironment) =>
		withHostedProjectAuthEngine(
			production,
			hostname,
			(engine) =>
				engine.dispatch(
					new Request(`https://${hostname}/api/auth/get-session`),
				),
			env,
		);

	await expect(direct(production, selected)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	fixture.admitted = { writer: "allauth", revision: 1 };
	expect((await direct(production, selected)).status).toBe(202);
	expect((await hosted(selected)).status).toBe(202);
	await expect(direct(sibling, selected)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(direct(production, environment)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(hosted(otherSelection)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	fixture.admitted = { writer: "legacy", revision: 2 };
	await expect(direct(production, environment)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(hosted(environment)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(
		projectRuntime.confirmProjectEngine(production, selected),
	).rejects.toThrow("The project writer is unavailable.");
	const reselected = {
		...environment,
		ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({ [id]: 2 }),
	};
	await expect(
		projectRuntime.confirmProjectEngine(production, reselected),
	).resolves.toBeUndefined();
	fixture.admitted = { writer: "allauth", revision: 3 };
	await expect(direct(production, selected)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(hosted(selected)).rejects.toThrow(
		"The project writer is unavailable.",
	);
	await expect(
		projectRuntime.confirmProjectEngine(production, selected),
	).rejects.toThrow("The project writer is unavailable.");
	expect((await direct(production, reselected)).status).toBe(202);
	expect((await hosted(reselected)).status).toBe(202);
});

it("requires exact managed transport bindings before preparing the selected internal realm", async () => {
	const id = "8d0da368-94b3-4897-988e-39c320a3e852";
	const internal: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		workspaceId: platformWorkspaceId,
		environment: "development",
	};
	const selected = { ...environment, ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id };
	const query = vi.fn(async (sql: string) => ({
		rows: sql.includes('"allauthCustomHostname"')
			? []
			: [{ slug: internal.slug, webhookGuardInstalled: true }],
	}));
	const database = { query } as unknown as Pick<Pool, "query">;
	query.mockResolvedValueOnce({
		rows: [{ slug: internal.slug, webhookGuardInstalled: false }],
	});
	await expect(
		verifyProjectEngineReadiness(database, selected, [id]),
	).rejects.toThrow("The project webhook writer migration is unavailable.");
	const accounts = "fixture-app-accounts.allauth.co";
	const frontendApi = "fixture-app-api.allauth.co";
	fixture.getProject.mockReset().mockResolvedValue(internal);
	const binding = (hostname: string) => ({
		kind: hostname === frontendApi ? "frontend-api" : "accounts",
		hostname,
		project: internal,
	});
	fixture.resolveHostedBinding
		.mockReset()
		.mockImplementation(async (hostname: string) => binding(hostname));
	const confirm = vi
		.spyOn(projectRuntime, "confirmProjectEngine")
		.mockResolvedValue(undefined);
	try {
		fixture.resolveHostedBinding.mockResolvedValueOnce({
			kind: "accounts",
			hostname: accounts,
			project: { ...internal, schemaName: project().schemaName },
		});
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project accounts hostname is unavailable.");
		fixture.resolveHostedBinding.mockImplementation(async (hostname: string) =>
			hostname === frontendApi
				? { ...binding(hostname), kind: "accounts" }
				: binding(hostname),
		);
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project frontend-api hostname is unavailable.");
		expect(confirm).not.toHaveBeenCalled();
		fixture.resolveHostedBinding.mockImplementation(async (hostname: string) =>
			binding(hostname),
		);
		fixture.getProject.mockResolvedValueOnce(internal).mockResolvedValueOnce({
			...internal,
			id: "0953c4f5-a783-4e91-9055-a05ead278cd0",
		});
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project selection changed during readiness.");
		expect(confirm.mock.calls).toEqual([
			[internal, selected],
			[internal, selected, accounts],
			[internal, selected, frontendApi],
		]);
	} finally {
		fixture.resolveHostedBinding.mockReset();
		confirm.mockRestore();
	}
});

it("prepares every active custom transport and rejects a custom binding change during readiness", async () => {
	const id = "8d0da368-94b3-4897-988e-39c320a3e852";
	const internal: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		workspaceId: platformWorkspaceId,
		environment: "development",
	};
	const selected = { ...environment, ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id };
	const managedAccounts = "fixture-app-accounts.allauth.co";
	const managedFrontendApi = "fixture-app-api.allauth.co";
	const customAccounts = {
		kind: "accounts",
		hostname: "accounts.customer.fixture.example",
	};
	const customFrontendApi = {
		kind: "frontend-api",
		hostname: "frontend-api.customer.fixture.example",
	};
	let customHostnames = [customAccounts, customFrontendApi];
	const query = vi.fn(async (sql: string) => ({
		rows: sql.includes('"allauthCustomHostname"')
			? customHostnames
			: [{ slug: internal.slug, webhookGuardInstalled: true }],
	}));
	const database = { query } as unknown as Pick<Pool, "query">;
	fixture.getProject.mockReset().mockResolvedValue(internal);
	const binding = (hostname: string) => ({
		kind:
			hostname === managedFrontendApi || hostname === customFrontendApi.hostname
				? "frontend-api"
				: "accounts",
		hostname,
		project: internal,
	});
	fixture.resolveHostedBinding.mockImplementation(async (hostname: string) =>
		binding(hostname),
	);
	const confirm = vi
		.spyOn(projectRuntime, "confirmProjectEngine")
		.mockImplementation(async (_project, _settings, hostname) => {
			if (hostname === customFrontendApi.hostname)
				throw new Error("Fixture custom transport is unavailable.");
		});
	try {
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("Fixture custom transport is unavailable.");
		expect(confirm).toHaveBeenCalledWith(internal, selected);
		for (const hostname of [
			managedAccounts,
			managedFrontendApi,
			customAccounts.hostname,
			customFrontendApi.hostname,
		])
			expect(confirm).toHaveBeenCalledWith(internal, selected, hostname);
		confirm.mockResolvedValue(undefined);
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).resolves.toBeUndefined();
		fixture.resolveHostedBinding.mockImplementation(
			async (hostname: string) => ({
				...binding(hostname),
				project:
					hostname === customFrontendApi.hostname
						? { ...internal, id: "0953c4f5-a783-4e91-9055-a05ead278cd0" }
						: internal,
			}),
		);
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project frontend-api hostname is unavailable.");
		fixture.resolveHostedBinding.mockImplementation(async (hostname: string) =>
			binding(hostname),
		);
		confirm.mockImplementation(async (_project, _settings, hostname) => {
			if (hostname === managedAccounts)
				customHostnames = [
					{ ...customAccounts, kind: "frontend-api" },
					{ ...customFrontendApi, kind: "accounts" },
				];
		});
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project hosted hostnames changed during readiness.");
	} finally {
		fixture.resolveHostedBinding.mockReset();
		confirm.mockRestore();
	}
});

it("allows direct-only self-hosted development without an active custom pair and detects a pair activated during readiness", async () => {
	const id = "8d0da368-94b3-4897-988e-39c320a3e852";
	const development: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		environment: "development",
		projectEngineFenced: true,
	};
	const selected = {
		...environment,
		ALLAUTH_PROJECT_ENGINE_DEVELOPMENT_REVISIONS: JSON.stringify({ [id]: 0 }),
		ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
		CLOUDFLARE_SAAS_READY: "false",
	};
	const frontendApi = "frontend-api.customer.fixture.example";
	const pair = [
		{ kind: "accounts", hostname: "accounts.customer.fixture.example" },
		{ kind: "frontend-api", hostname: frontendApi },
	];
	let customHostnames: typeof pair = [];
	const query = vi.fn(async (sql: string) => ({
		rows: sql.includes('"allauthCustomHostname"')
			? customHostnames
			: [{ slug: development.slug, webhookGuardInstalled: true }],
	}));
	const database = { query } as unknown as Pick<Pool, "query">;
	fixture.getProject.mockReset().mockResolvedValue(development);
	fixture.resolveHostedBinding.mockReset().mockResolvedValue(null);
	const confirm = vi
		.spyOn(projectRuntime, "confirmProjectEngine")
		.mockResolvedValue(undefined);
	try {
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).resolves.toBeUndefined();
		expect(confirm.mock.calls).toEqual([[development, selected]]);
		expect(fixture.resolveHostedBinding).not.toHaveBeenCalled();
		confirm.mockImplementation(async () => {
			customHostnames = pair;
		});
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project hosted hostnames changed during readiness.");
		await expect(
			verifyProjectEngineReadiness(database, selected, [id]),
		).rejects.toThrow("The project accounts hostname is unavailable.");
		expect(fixture.resolveHostedBinding).toHaveBeenCalledWith(
			frontendApi,
			selected,
		);
		expect(confirm).toHaveBeenCalledTimes(2);
	} finally {
		fixture.resolveHostedBinding.mockReset();
		confirm.mockRestore();
	}
});

it("prepares direct and hosted writers for a realm with three active custom domain pairs", async () => {
	const id = "8d0da368-94b3-4897-988e-39c320a3e852";
	const internal: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		workspaceId: platformWorkspaceId,
		environment: "development",
	};
	const selected = { ...environment, ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id };
	const custom = ["accounts", "frontend-api"].flatMap((kind) =>
		["first", "second", "third"].map((name) => ({
			kind,
			hostname: `${kind}.${name}.fixture.example`,
		})),
	);
	const hosted = [
		{ kind: "accounts", hostname: "fixture-app-accounts.allauth.co" },
		{ kind: "frontend-api", hostname: "fixture-app-api.allauth.co" },
		...custom,
	];
	const query = vi.fn(async (sql: string) => ({
		rows: sql.includes('"allauthCustomHostname"')
			? custom
			: [{ slug: internal.slug, webhookGuardInstalled: true }],
	}));
	const database = { query } as unknown as Pick<Pool, "query">;
	fixture.getProject.mockReset().mockResolvedValue(internal);
	fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
	fixture.resolveHostedBinding
		.mockReset()
		.mockImplementation(async (hostname: string) => {
			const target = hosted.find((host) => host.hostname === hostname);
			return target ? { ...target, project: internal } : null;
		});
	try {
		await fixture.createOwned.withImplementation(
			async () => {
				await new Promise<void>((resolve) => setImmediate(resolve));
				return { dispatch: async () => new Response(null, { status: 202 }) };
			},
			async () => {
				await expect(
					verifyProjectEngineReadiness(database, selected, [id]),
				).resolves.toBeUndefined();
			},
		);
		const prepared = fixture.createOwned.mock.calls.map(([options]) => options);
		expect(prepared.map(({ project }) => project.id)).toEqual(
			Array(hosted.length + 1).fill(id),
		);
		expect(prepared.map(({ transport }) => transport)).toEqual([
			{ kind: "direct" },
			...hosted.map(({ hostname }) => ({
				kind: "hosted",
				origin: `https://${hostname}`,
			})),
		]);
	} finally {
		fixture.resolveHostedBinding.mockReset();
	}
});

it("prepares every selected production realm and rejects a hostname rebound to another selected realm", async () => {
	const firstId = "0953c4f5-a783-4e91-9055-a05ead278cd0";
	const secondId = "8d0da368-94b3-4897-988e-39c320a3e852";
	const first: Project = {
		...project(),
		id: firstId,
		slug: "fixture-first",
		schemaName: `allauth_project_${firstId.replaceAll("-", "")}`,
		projectEngineFenced: true,
	};
	const second: Project = {
		...first,
		id: secondId,
		slug: "fixture-second",
		schemaName: `allauth_project_${secondId.replaceAll("-", "")}`,
		workspaceId: "c61c3ddc-de6c-4fc8-b307-bd8bf308d859",
	};
	const selected = {
		...environment,
		ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({
			[firstId]: 0,
			[secondId]: 2,
		}),
	};
	const firstHostname = `${first.slug}-accounts.allauth.co`;
	const firstFrontendApi = `${first.slug}-api.allauth.co`;
	const secondHostname = `${second.slug}-accounts.allauth.co`;
	const secondFrontendApi = `${second.slug}-api.allauth.co`;
	const secondCustomAccounts = {
		kind: "accounts",
		hostname: "accounts.fixture-second.example",
	};
	const secondCustomFrontendApi = {
		kind: "frontend-api",
		hostname: "frontend-api.fixture-second.example",
	};
	const query = vi.fn(async (sql: string, [id]: string[]) => {
		if (sql.includes('"allauthCustomHostname"'))
			return {
				rows:
					id === secondId
						? [secondCustomAccounts, secondCustomFrontendApi]
						: [],
			};
		return {
			rows: [
				{
					slug: id === firstId ? first.slug : second.slug,
					webhookGuardInstalled: true,
				},
			],
		};
	});
	const database = { query } as unknown as Pick<Pool, "query">;
	fixture.getProject
		.mockReset()
		.mockImplementation(async (slug: string) =>
			slug === first.slug ? first : second,
		);
	let customFrontendApiProject = second;
	fixture.resolveHostedBinding.mockImplementation(async (hostname: string) => ({
		kind: [
			firstFrontendApi,
			secondFrontendApi,
			secondCustomFrontendApi.hostname,
		].includes(hostname)
			? "frontend-api"
			: "accounts",
		hostname,
		project: [firstHostname, firstFrontendApi].includes(hostname)
			? first
			: hostname === secondCustomFrontendApi.hostname
				? customFrontendApiProject
				: second,
	}));
	const confirm = vi
		.spyOn(projectRuntime, "confirmProjectEngine")
		.mockResolvedValue(undefined);
	try {
		await expect(
			verifyProjectEngineReadiness(database, selected, [firstId, secondId]),
		).resolves.toBeUndefined();
		expect(confirm.mock.calls).toEqual([
			[first, selected],
			[first, selected, firstHostname],
			[first, selected, firstFrontendApi],
			[second, selected],
			[second, selected, secondHostname],
			[second, selected, secondFrontendApi],
			[second, selected, secondCustomAccounts.hostname],
			[second, selected, secondCustomFrontendApi.hostname],
		]);
		customFrontendApiProject = first;
		await expect(
			verifyProjectEngineReadiness(database, selected, [firstId, secondId]),
		).rejects.toThrow("The project frontend-api hostname is unavailable.");
		fixture.getProject.mockResolvedValueOnce({
			...second,
			projectEngineFenced: false,
		});
		await expect(
			verifyProjectEngineReadiness(database, selected, [secondId]),
		).rejects.toThrow(
			"The project is outside the allowed workspace or environment.",
		);
	} finally {
		fixture.resolveHostedBinding.mockReset();
		confirm.mockRestore();
	}
});

it("rechecks candidate compatibility at activation and rejects a stale preparation revision after rollback", async () => {
	const id = "8d0da368-94b3-4897-988e-39c320a3e852";
	const internal: Project = {
		...project(),
		id,
		schemaName: `allauth_project_${id.replaceAll("-", "")}`,
		workspaceId: platformWorkspaceId,
		environment: "development",
	};
	const env = { ...environment, ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: id };
	fixture.getProject.mockResolvedValue(internal);
	fixture.readAuthPolicy.mockResolvedValue(defaultStoredAuthPolicy());
	await projectRuntime.confirmProjectEngine(internal, env);
	expect(fixture.createOwned).toHaveBeenCalledTimes(1);

	fixture.admitted = { writer: "allauth", revision: 1 };
	fixture.createOwned.mockRejectedValueOnce(
		new Error("Incompatible persisted setting."),
	);
	await expect(
		withProjectAuthEngine(internal.slug, async () => undefined, env),
	).rejects.toThrow("Incompatible persisted setting.");
	expect(fixture.createOwned).toHaveBeenCalledTimes(2);

	fixture.admitted = { writer: "legacy", revision: 2 };
	await expect(
		projectRuntime.confirmProjectEngine(internal, env),
	).rejects.toThrow("The project writer is unavailable.");
	expect(fixture.createOwned).toHaveBeenCalledTimes(2);

	fixture.createOwned.mockRejectedValueOnce(
		new Error("Incompatible reactivation configuration."),
	);
	await expect(
		projectRuntime.confirmProjectEngine(internal, {
			...env,
			ALLAUTH_PROJECT_ENGINE_INTERNAL_PREPARE_REVISION: "2",
		}),
	).rejects.toThrow("Incompatible reactivation configuration.");
	expect(fixture.createOwned).toHaveBeenCalledTimes(3);
});
