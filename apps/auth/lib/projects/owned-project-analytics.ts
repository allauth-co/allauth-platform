import { CompiledQuery, Kysely, PostgresDialect, sql } from "kysely";
import type { Pool } from "pg";
import {
	createAuthenticatedActivityCollector,
	isControlActivityMutation,
} from "../control/analytics-activity";
import {
	analyticsHistoryQuery,
	queryAnalyticsHistory,
} from "../control/analytics-history";
import {
	AnalyticsQueryError,
	analyticsEntitiesQuery,
	analyticsQuery,
	queryControlAnalytics,
	queryControlAnalyticsEntities,
} from "../control/analytics-queries";
import type {
	AnalyticsEntitiesFilters,
	AnalyticsFilters,
} from "../control/analytics-types";
import { isPrimaryAuthenticationPath } from "../control/event-contract";
import { queryRevenueHistory } from "../control/revenue-history";
import { canonicalIP } from "../control/security-policy";
import type { ControlDatabase, ControlPrincipal } from "../control/types";
import type { CredentialRealm, ManagedRealm } from "./credential-realm";
import {
	credentialNamespace,
	credentialSchema,
	managementPath,
	platformCredentialRealm,
} from "./credential-realm";
import { accountLinkJson } from "./owned-project-account-links";
import { lockOwnedProjectWorkspaceAdministrator } from "./owned-project-admin-authority";
import { createProjectEngineStore } from "./owned-project-engine-store";
import { admitOwnedProjectNativeRoute } from "./owned-project-native-admission";

const summaryPath = "/control/analytics";
const entitiesPath = "/control/analytics/entities";
const historyPath = "/control/analytics/history";
const publicMutations = new Set([
	"/request-password-reset",
	"/reset-password",
	"/phone-number/send-otp",
	"/phone-number/request-password-reset",
	"/phone-number/reset-password",
]);

function hasCohort(
	filters: AnalyticsFilters | AnalyticsEntitiesFilters,
): filters is AnalyticsEntitiesFilters {
	return "cohort" in filters;
}

/** Public recovery and sign-in responses cannot establish activity for an incoming cookie. */
export function isOwnedProjectActivityMutation(path: string, method: string) {
	return (
		isControlActivityMutation(path, method) &&
		!path.startsWith("/organization/") &&
		!isPrimaryAuthenticationPath(path) &&
		!publicMutations.has(path)
	);
}

/** Project analytics reads and collection share the scope used by the selected writer. */
export function createOwnedProjectAnalytics(options: {
	database: Pool;
	project: CredentialRealm;
	workspace?: {
		project: ManagedRealm;
		platformOrigin: string;
		readWorkspacePrincipal(headers: Headers): Promise<ControlPrincipal | null>;
	};
	origin: string;
	basePath: string;
	trustedIP(request: Request): string | null;
}) {
	const schema = credentialSchema(credentialNamespace(options.project));
	const direct = managementPath(options.project);
	if (
		options.workspace &&
		(options.workspace.project === platformCredentialRealm ||
		options.project === platformCredentialRealm
			? options.workspace.project !== options.project
			: options.workspace.project.schemaName !== schema ||
				options.workspace.project.slug !== options.project.slug)
	)
		throw new Error("Analytics workspace does not match its project.");
	const store = createProjectEngineStore(options.database, schema);
	const database: ControlDatabase = new Kysely({
		dialect: new PostgresDialect({ pool: options.database }),
	});
	const activity = createAuthenticatedActivityCollector(database, schema);

	/** Derived analytics can be retried by another successful request on the same UTC day. */
	async function collect(work: () => Promise<void> | undefined) {
		try {
			await work();
		} catch {
			console.warn("AllAuth project analytics activity could not be recorded.");
		}
	}

	async function read(request: Request, path: string) {
		if (
			request.method !== "GET" ||
			(path !== summaryPath && path !== entitiesPath && path !== historyPath)
		)
			return;
		const url = new URL(request.url);
		const workspace = options.workspace;
		const forbidden = () =>
			accountLinkJson(
				{ message: "A verified workspace administrator is required." },
				403,
			);
		if (
			!workspace ||
			options.basePath !== direct ||
			options.origin !== workspace.platformOrigin ||
			url.origin !== workspace.platformOrigin ||
			url.pathname !== direct + path ||
			request.headers.has("authorization")
		)
			return forbidden();
		const ip = canonicalIP(options.trustedIP(request));
		if (ip) {
			const limited = await store.transaction((client) =>
				admitOwnedProjectNativeRoute(client, ip, path, {
					max: 100,
					windowMs: 60_000,
				}),
			);
			if (limited) return limited;
		}
		const query = Object.fromEntries(url.searchParams);
		if (
			path === historyPath &&
			url.searchParams.size !== Object.keys(query).length
		)
			return accountLinkJson(
				{ message: "Supply each query parameter once." },
				400,
			);
		const parsed = (
			path === historyPath
				? analyticsHistoryQuery
				: path === summaryPath
					? analyticsQuery
					: analyticsEntitiesQuery
		).safeParse(query);
		if (!parsed.success)
			return accountLinkJson(
				{
					code: "VALIDATION_ERROR",
					message: parsed.error.issues
						.map(
							({ path, message }) =>
								`[query${path.length ? `.${path.join(".")}` : ""}] ${message}`,
						)
						.join("; "),
				},
				400,
			);
		const actor = await workspace.readWorkspacePrincipal(request.headers);
		if (!actor || actor.user.id !== actor.session.userId) return forbidden();
		const filters = parsed.data;
		try {
			return await database.transaction().execute(async (transaction) => {
				const authorized = await lockOwnedProjectWorkspaceAdministrator(
					{
						query: (text, values) =>
							transaction.executeQuery(CompiledQuery.raw(text, values)),
					},
					workspace.project,
					actor,
				);
				if (!authorized) return forbidden();
				await sql`SET LOCAL search_path TO ${sql.id(schema)}`.execute(
					transaction,
				);
				if ("report" in filters) {
					if (filters.report === "revenue") {
						return accountLinkJson(
							await queryRevenueHistory(
								transaction,
								workspace.project === platformCredentialRealm
									? null
									: workspace.project.id,
								filters,
							),
						);
					}
					const history = await queryAnalyticsHistory(transaction, filters);
					return history
						? accountLinkJson(history)
						: accountLinkJson(
								{ message: "Activity history is unavailable for this user." },
								404,
							);
				}
				const result = hasCohort(filters)
					? await queryControlAnalyticsEntities(transaction, filters)
					: await queryControlAnalytics(transaction, filters);
				return accountLinkJson(result);
			});
		} catch (error) {
			if (error instanceof AnalyticsQueryError)
				return accountLinkJson({ message: error.message }, error.statusCode);
			throw error;
		}
	}

	return {
		read,
		session(...input: Parameters<typeof activity.session>) {
			return collect(() => activity.session(...input));
		},
		mutation(token: string) {
			return collect(() => activity.byToken(token));
		},
	};
}
