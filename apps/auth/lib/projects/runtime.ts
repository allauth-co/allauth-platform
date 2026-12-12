import { createHmac } from "node:crypto";
import { Pool } from "pg";
import type { AuthEngine, ProjectAuthScope } from "../auth-engine";
import { getAuthEnvironment } from "../auth-environment";
import type { AuthPolicy } from "../auth-policy/policy";
import { readAuthPolicy } from "../auth-policy/storage";
import { ownedAvatarSelected } from "../avatars/lifecycle";
import type { AuthEnvironment } from "../configuration";
import { authOrigin, setting } from "../configuration";
import { closeDeliveryPool } from "../managed/delivery";
import { readOAuth } from "../managed/oauth-storage";
import { projectEmailAliasVariable } from "../project-email-alias-config";
import { selectedNativePasskeys } from "../project-native-passkeys";
import {
	appleConfigurationVersion,
	readProjectAppleProvider,
} from "../project-providers/apple";
import {
	microsoftConfigurationVersion,
	readProjectMicrosoftProvider,
} from "../project-providers/microsoft";
import { readGoogleProvider } from "../project-providers/repository";
import { createBoundedProjectCache } from "./cache";
import {
	observeProjectEngine,
	projectEngineMetricsSelected,
} from "./engine-metrics";
import { projectOriginFingerprint } from "./origins";
import type { OwnedProjectSCIMConsole } from "./owned-project-scim-console";
import { projectSamlApprovalValue } from "./project-engine-binding";
import {
	projectAgentReplayApprovalValue,
	projectAgentReplayApproved,
	projectAgentReplayBridgeSelected,
	projectEnginePreparationRevision,
	projectEngineSelected,
	selectProjectEngine,
} from "./project-engine-internal-selection";
import {
	closeProjectWriterPool,
	projectWriterLease,
} from "./project-engine-internal-writer";
import { selectRehearsalProjectEngine } from "./project-engine-rehearsal-selection";
import { projectWriterUnavailable } from "./project-engine-unavailable";
import type { ProjectEngineWriterState } from "./project-engine-writer-lease";
import { projectEngineWriterConnectionOptions } from "./project-engine-writer-lease";
import { localizeProjectErrors } from "./project-error-localization";
import { projectSecret } from "./project-secret";
import type { Project } from "./registry";
import { getProject, projectRegistryPool } from "./registry";
import { consumeProxySessionCheck } from "./session-introspection-admission";
import { checkedProjectSchema } from "./validation";

interface Entry {
	engine: AuthEngine;
	env: AuthEnvironment;
	project: Project;
	pool: Pool;
}

const entries = createBoundedProjectCache<Entry>(8, (entry) =>
	entry.pool.end(),
);

/** Build AllAuth for the selected, database-fenced project realm. */
export type ProjectEngineBuilder = (input: {
	database: Pool;
	project: Project;
	policy: AuthPolicy;
	baseURL: string;
	basePath: string;
	signingSecret: string;
	credentialHashSecret: string;
}) => AuthEngine | Promise<AuthEngine>;

interface IsolatedProjectEngineFixture {
	projectId: string;
	schemaName: string;
	databaseURL: string;
	build: ProjectEngineBuilder;
}

let fixture: Readonly<IsolatedProjectEngineFixture> | undefined;
let projectRuntimeStarted = false;

/** Install once, before any project is used, in a disposable local test process. */
export function installIsolatedProjectEngineFixture(
	selection: IsolatedProjectEngineFixture,
) {
	const url = new URL(selection.databaseURL);
	if (
		process.env.NODE_ENV !== "test" ||
		fixture ||
		projectRuntimeStarted ||
		!/^postgres(?:ql)?:$/.test(url.protocol) ||
		url.hostname !== "127.0.0.1" ||
		url.port !== "55445" ||
		!/^\/allauth_hosted_[a-f0-9]{32}$/.test(url.pathname) ||
		!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(
			selection.projectId,
		) ||
		selection.schemaName !==
			`allauth_project_${selection.projectId.replaceAll("-", "")}`
	)
		throw new Error(
			"The owned project engine fixture requires a new isolated development realm.",
		);
	fixture = Object.freeze({ ...selection, databaseURL: url.href });
}

function fixtureFor(project: Project, env: AuthEnvironment) {
	if (!fixture || fixture.projectId !== project.id) return;
	if (
		project.environment !== "development" ||
		project.schemaName !== fixture.schemaName ||
		new URL(setting(env, "DATABASE_URL")).href !== fixture.databaseURL
	)
		throw projectWriterUnavailable();
	return fixture;
}

export { projectSecret } from "./project-secret";

function bindOwnedDirectTransport(
	engine: AuthEngine,
	origin: string,
): AuthEngine {
	function bind(request: Request) {
		const incoming = new URL(request.url);
		if (incoming.origin === origin) return request;
		// Standalone Next may use the listener address in Request.url. The project
		// route already selects the realm and verifies signed requests before dispatch.
		const url = new URL(origin);
		url.pathname = incoming.pathname;
		url.search = incoming.search;
		return new Request(url, request);
	}
	return {
		...engine,
		dispatch: (request) => engine.dispatch(bind(request)),
		readSession: (request) => engine.readSession(bind(request)),
	};
}

async function build(
	project: Project,
	environment: AuthEnvironment,
	policy: AuthPolicy,
	publicOrigin: string | undefined,
	owned: ProjectEngineBuilder,
	writer?: ProjectEngineWriterState,
): Promise<Entry> {
	const schema = checkedProjectSchema(project.schemaName);
	const pool = new Pool({
		connectionString: setting(environment, "DATABASE_URL"),
		max: 2,
		connectionTimeoutMillis: 10000,
		idleTimeoutMillis: 10000,
		allowExitOnIdle: true,
		options: writer
			? `-c search_path=${schema} ${projectEngineWriterConnectionOptions(project.id, writer)}`
			: `-c search_path=${schema}`,
	});
	pool.on("error", () =>
		console.error("AllAuth project database connection error."),
	);
	const secret = projectSecret(environment, project.id);
	const env = {
		...environment,
		ALLAUTH_AUTH_SECRET: secret,
		BETTER_AUTH_SECRET: secret,
		SCIM_CREDENTIAL_HASH_SECRET: createHmac(
			"sha256",
			setting(environment, "SCIM_CREDENTIAL_HASH_SECRET"),
		)
			.update(project.id)
			.digest("hex"),
	};
	try {
		const basePath = publicOrigin
			? "/api/auth"
			: `/api/projects/${project.slug}/auth`;
		const metricsEnabled = projectEngineMetricsSelected(
			environment,
			project.id,
		);
		const baseURL = publicOrigin ?? authOrigin(environment);
		const engine = await owned({
			database: pool,
			project,
			policy,
			baseURL,
			basePath,
			signingSecret: secret,
			credentialHashSecret: env.SCIM_CREDENTIAL_HASH_SECRET,
		});
		const boundEngine = publicOrigin
			? engine
			: bindOwnedDirectTransport(engine, baseURL);
		return {
			engine: metricsEnabled
				? observeProjectEngine(localizeProjectErrors(boundEngine), {
						projectId: project.id,
						writer: "allauth",
						transport: publicOrigin ? "hosted" : "project",
						basePath,
					})
				: localizeProjectErrors(boundEngine),
			env,
			project,
			pool,
		};
	} catch (error) {
		await pool.end();
		throw error;
	}
}

/** Cache and connection counts remain bounded, including when many different projects are requested. */
async function withProjectEntry<T>(
	project: Project,
	env: AuthEnvironment,
	publicOrigin: string | undefined,
	callback: (entry: Entry, project: Project) => Promise<T>,
): Promise<T> {
	projectRuntimeStarted = true;
	const rehearsal =
		fixtureFor(project, env)?.build ??
		(await selectRehearsalProjectEngine(project, env));
	if (rehearsal)
		return withConfiguredProjectEntry(
			project,
			env,
			publicOrigin,
			callback,
			rehearsal,
		);
	const lease = projectWriterLease(project, env);
	if (!lease) throw projectWriterUnavailable();
	return lease.withCurrent(({ writer, revision, nativeAgentHosts }) => {
		const candidate =
			writer === "allauth"
				? selectProjectEngine(project, env, {
						revision,
						preparing: false,
						nativeAgentHosts,
					})
				: undefined;
		if (!candidate) throw projectWriterUnavailable();
		return withConfiguredProjectEntry(
			project,
			env,
			publicOrigin,
			callback,
			candidate,
			{ writer, revision },
			false,
			nativeAgentHosts,
		);
	});
}

async function withConfiguredProjectEntry<T>(
	project: Project,
	env: AuthEnvironment,
	publicOrigin: string | undefined,
	callback: (entry: Entry, project: Project) => Promise<T>,
	owned: ProjectEngineBuilder,
	writer?: ProjectEngineWriterState,
	preparing = false,
	nativeAgentHosts = false,
) {
	const [configured, googleProvider, oauth] = await Promise.all([
		readAuthPolicy(project.id, env),
		readGoogleProvider(project.id, env),
		readOAuth(projectRegistryPool(env), project.id),
	]);
	const apple = readProjectAppleProvider(env, project.slug);
	const microsoft = readProjectMicrosoftProvider(env, project.slug);
	const aliasConfiguration = setting(
		env,
		projectEmailAliasVariable(project.slug),
	);
	const aliasVersion = aliasConfiguration
		? createHmac("sha256", setting(env, "ALLAUTH_AUTH_SECRET"))
				.update(aliasConfiguration)
				.digest("hex")
		: "";
	const samlApproval = writer && projectSamlApprovalValue(project, env);
	const samlApprovalVersion = samlApproval
		? createHmac("sha256", setting(env, "ALLAUTH_AUTH_SECRET"))
				.update(samlApproval)
				.digest("hex")
		: "";
	const agentApproval = writer && projectAgentReplayApprovalValue(project, env);
	const agentApprovalVersion = agentApproval
		? createHmac("sha256", setting(env, "ALLAUTH_AUTH_SECRET"))
				.update(agentApproval)
				.digest("hex")
		: "";
	const agentBridge = projectAgentReplayBridgeSelected(project, env);
	// Transport secrets can rotate while the native auth instance remains cached.
	// Verification must receive the registry row read for this request.
	return entries.use(
		`${project.id}:${configured.version}:engine:${preparing ? "preflight:" : ""}${writer ? `${writer.writer}:${writer.revision}` : "owned-fixture"}:metrics:${projectEngineMetricsSelected(env, project.id)}:origins:${projectOriginFingerprint(project)}:owned-avatars:${ownedAvatarSelected(env, project.id)}:native-passkeys:${selectedNativePasskeys(env, project, publicOrigin).version}:oauth:${oauth.version}:google:${googleProvider.version}:microsoft:${microsoftConfigurationVersion(microsoft)}:apple:${appleConfigurationVersion(apple)}:${apple ? Math.floor(Date.now() / 86400000) : 0}:aliases:${aliasVersion}:saml:${samlApprovalVersion}:agent:${agentBridge}:${agentApprovalVersion}:${nativeAgentHosts}:${publicOrigin ?? ""}`,
		() => build(project, env, configured.policy, publicOrigin, owned, writer),
		(entry) => callback(entry, project),
	);
}

async function withDirectProjectEntry<T>(
	slug: string,
	callback: (entry: Entry, project: Project) => Promise<T>,
	environment?: AuthEnvironment,
) {
	const env = environment || (await getAuthEnvironment());
	const project = await getProject(slug, env);
	return withProjectEntry(project, env, undefined, callback);
}

/** Use the selected writer for the existing directory console API. */
export function withProjectSCIMConsole(
	slug: string,
	callback: (
		manage: OwnedProjectSCIMConsole | undefined,
		env: AuthEnvironment,
		project: Project,
	) => Promise<Response>,
) {
	return withDirectProjectEntry(slug, (entry, project) =>
		callback(entry.engine.manageSCIMConsole, entry.env, project),
	);
}

/** Manage the selected project organization under its current writer lease. */
export function withProjectOrganizationConsole(
	slug: string,
	callback: (
		manage: AuthEngine["manageOrganizationConsole"],
		env: AuthEnvironment,
		project: Project,
	) => Promise<Response>,
) {
	return withDirectProjectEntry(slug, (entry, project) =>
		callback(entry.engine.manageOrganizationConsole, entry.env, project),
	);
}

export function withProjectUserConsole(
	slug: string,
	callback: (
		manage: AuthEngine["manageUserConsole"],
		env: AuthEnvironment,
		project: Project,
	) => Promise<Response>,
) {
	return withDirectProjectEntry(slug, (entry, project) =>
		callback(entry.engine.manageUserConsole, entry.env, project),
	);
}

export function withProjectApplicationConsole(
	slug: string,
	callback: (
		manage: AuthEngine["manageApplicationConsole"],
		env: AuthEnvironment,
		project: Project,
	) => Promise<Response>,
) {
	return withDirectProjectEntry(slug, (entry, project) =>
		callback(entry.engine.manageApplicationConsole, entry.env, project),
	);
}

export async function closeProjectInstances() {
	await entries.close();
	await Promise.all([closeProjectWriterPool(), closeDeliveryPool()]);
}

/** Pair dispatch and admission with the same checked PostgreSQL project schema. */
export async function withProjectAuthEngine<T>(
	slug: string,
	callback: (
		scope: ProjectAuthScope,
		env: AuthEnvironment,
		project: Project,
	) => Promise<T>,
	environment?: AuthEnvironment,
): Promise<T> {
	const env = environment || (await getAuthEnvironment());
	return withResolvedProjectAuthEngine(
		await getProject(slug, env),
		callback,
		env,
	);
}

/** Admit the same immutable registry binding used to verify the app proxy. */
export function withResolvedProjectAuthEngine<T>(
	project: Project,
	callback: (
		scope: ProjectAuthScope,
		env: AuthEnvironment,
		project: Project,
	) => Promise<T>,
	environment: AuthEnvironment,
): Promise<T> {
	return withProjectEntry(project, environment, undefined, (entry, current) =>
		callback(
			{
				engine: entry.engine,
				consumeAdmission: (key) => consumeProxySessionCheck(entry.pool, key),
			},
			entry.env,
			current,
		),
	);
}

/** Check the active writer and prepare a selected candidate without dispatching a request. */
export function confirmProjectEngine(
	project: Project,
	env: AuthEnvironment,
	hostname?: string,
) {
	const lease = projectWriterLease(project, env);
	if (!projectEngineSelected(env, project) || !lease)
		throw new Error("The project selection changed.");
	const origin = hostname ? `https://${hostname}` : undefined;
	return lease.withCurrent(async ({ writer, revision, nativeAgentHosts }) => {
		// Keep preflight separate from live cache entries. Legacy can
		// still change configuration until the database commits the switch.
		const preparing =
			writer === "legacy" &&
			revision === projectEnginePreparationRevision(env, project);
		if (preparing)
			projectAgentReplayApproved(project, env, { revision, preparing });
		if (writer === "legacy" && !preparing) throw projectWriterUnavailable();
		const candidate = selectProjectEngine(project, env, {
			revision,
			preparing,
			nativeAgentHosts,
		});
		if (!candidate) throw projectWriterUnavailable();
		await withConfiguredProjectEntry(
			project,
			env,
			origin,
			async (entry) => {
				if (!projectEngineSelected(env, entry.project))
					throw projectWriterUnavailable();
				await entry.engine.verifySamlReadiness?.();
			},
			candidate,
			preparing
				? { writer: "allauth", revision: revision + 1 }
				: { writer, revision },
			preparing,
			nativeAgentHosts,
		);
	});
}

/** Use the same verified custom hostname binding and project pool as hosted auth. */
export function withHostedProjectAuthEngine<T>(
	project: Project,
	hostname: string,
	callback: (engine: AuthEngine, env: AuthEnvironment) => Promise<T>,
	environment: AuthEnvironment,
): Promise<T> {
	return withProjectEntry(
		project,
		environment,
		`https://${hostname}`,
		(entry) => callback(entry.engine, entry.env),
	);
}
