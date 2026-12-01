import { existsSync } from "node:fs";
import { loadEnvFile } from "node:process";
import { Pool } from "pg";
import {
	developmentProjectEngineRevisionsSetting,
	productionProjectEngineRevisionsSetting,
	projectEngineIdPattern,
	protectedProjectEngineRevisionsSetting,
	readProjectEngineRevisions,
} from "./project-engine-rollout-selection.mjs";

// Match the deployment selector and take all writer states from one snapshot.
const inventoryQuery = `
	WITH projects AS (
		SELECT p.id, p.environment, p."projectEngineFenced" AS fenced, p."projectEngineNativeFromCreation" AS "nativeFromCreation",
			CASE
				WHEN NOT public.allauth_project_engine_binding_allowed(p.id,p."schemaName") THEN NULL
				WHEN p."projectEngineFenced" THEN p.environment
				ELSE 'internal'
			END AS scope,
			COALESCE(w.writer,'legacy') AS writer, COALESCE(w.revision,0) AS revision
		FROM public."allauthProject" p
		LEFT JOIN public."allauthProjectEngineWriter" w ON w."projectId"=p.id
	)
	SELECT
		(SELECT jsonb_build_object('writer',writer,'revision',revision)
			FROM public."allauthPlatformIssuerWriter" WHERE singleton) AS platform,
		COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY environment,id) FROM projects p),'[]'::jsonb) AS projects
`;

function deploymentSelection(env) {
	const internal = env.ALLAUTH_PROJECT_ENGINE_INTERNAL_ID?.trim();
	const revision =
		env.ALLAUTH_PROJECT_ENGINE_INTERNAL_PREPARE_REVISION?.trim() || "0";
	if (
		internal &&
		(!projectEngineIdPattern.test(internal) ||
			!/^(0|[1-9]\d{0,9})$/.test(revision) ||
			Number(revision) > 2_147_483_647)
	)
		throw new Error("The internal project selection is invalid.");
	return {
		internal: new Map([
			...(internal ? [[internal, Number(revision)]] : []),
			...readProjectEngineRevisions(
				env[protectedProjectEngineRevisionsSetting],
				"protected",
			),
		]),
		production: readProjectEngineRevisions(
			env[productionProjectEngineRevisionsSetting],
			"production",
		),
		development: readProjectEngineRevisions(
			env[developmentProjectEngineRevisionsSetting],
			"development",
		),
	};
}

function validWriter(state) {
	return Boolean(
		state &&
			["legacy", "allauth"].includes(state.writer) &&
			Number.isInteger(state.revision) &&
			state.revision >= 0 &&
			state.revision <= 2_147_483_647 &&
			(state.revision > 0 || state.writer === "legacy"),
	);
}

/** Report the writer and deployment preparation for every existing auth realm. */
export async function readAuthEngineInventory(database, env) {
	const selection = deploymentSelection(env);
	const {
		rows: [{ platform, projects } = {}],
	} = await database.query(inventoryQuery);
	if (!validWriter(platform))
		throw new Error("The platform issuer writer state is unavailable.");
	const inventory = projects.map(
		({
			id,
			environment,
			fenced,
			nativeFromCreation,
			scope,
			writer,
			revision,
		}) => {
			if (!validWriter({ writer, revision }))
				throw new Error("A project writer state is unavailable.");
			const requiredPreparationRevision =
				revision - Number(writer === "allauth");
			const selected = scope
				? (selection[scope].get(id) ??
					(nativeFromCreation === true ? 0 : undefined))
				: undefined;
			if (scope) selection[scope].delete(id);
			const prepared = selected === requiredPreparationRevision;
			let effectiveWriter = writer;
			if (!scope) effectiveWriter = fenced ? "unavailable" : "legacy";
			else if (writer === "allauth" && !prepared)
				effectiveWriter = "unavailable";
			return {
				id,
				environment,
				scope,
				writer,
				revision,
				effectiveWriter,
				requiredPreparationRevision,
				prepared,
			};
		},
	);
	const unmatchedSelections = Object.entries(selection).flatMap(
		([scope, projects]) => [...projects.keys()].map((id) => ({ id, scope })),
	);
	return {
		platform,
		projects: inventory,
		unmatchedSelections,
		allWritersOnAllAuth:
			platform.writer === "allauth" &&
			unmatchedSelections.length === 0 &&
			inventory.every(({ effectiveWriter }) => effectiveWriter === "allauth"),
	};
}

async function main(args) {
	const [mode, ...extra] = args;
	if (
		extra.length ||
		(mode !== undefined && mode !== "--require-allauth-writers")
	)
		throw new Error(
			"Usage: node scripts/auth-engine-inventory.mjs [--require-allauth-writers]",
		);
	if (existsSync(".env.local")) loadEnvFile(".env.local");
	const connectionString = process.env.DATABASE_URL;
	if (!connectionString) throw new Error("DATABASE_URL is required.");
	const database = new Pool({
		connectionString,
		max: 1,
		connectionTimeoutMillis: 5_000,
		statement_timeout: 10_000,
		options: "-c default_transaction_read_only=on",
	});
	try {
		const report = await readAuthEngineInventory(database, process.env);
		console.log(JSON.stringify(report));
		if (mode && !report.allWritersOnAllAuth) process.exitCode = 1;
	} catch {
		throw new Error(
			"Could not read the AllAuth writer inventory. Check database access, migrations and deployment selections.",
		);
	} finally {
		await database.end();
	}
}

if (import.meta.main) await main(process.argv.slice(2));
