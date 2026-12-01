import assert from "node:assert/strict";
import { test } from "node:test";
import { readAuthEngineInventory } from "./auth-engine-inventory.mjs";

const production = "01b357bd-b7aa-41d6-b223-fbd6cac2dd74";
const development = "525d8fbd-febd-46d4-9d63-e0348f835324";
const internal = "ec1d4846-851c-4578-97f1-0d39d03b89aa";
const unregistered = "35e74a48-1f5c-40c1-92bf-8162622cb0c1";
const selected = {
	ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({
		[production]: 2,
	}),
	ALLAUTH_PROJECT_ENGINE_DEVELOPMENT_REVISIONS: JSON.stringify({
		[development]: 3,
	}),
	ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: internal,
};

function inventory(
	projects,
	env = selected,
	platform = { writer: "allauth", revision: 1 },
) {
	let queries = 0;
	return readAuthEngineInventory(
		{
			async query(sql) {
				queries++;
				assert.equal(
					queries,
					1,
					"writers must come from one database snapshot",
				);
				assert.match(sql, /SELECT/);
				assert.match(sql, /allauthPlatformIssuerWriter/);
				assert.match(sql, /allauthProjectEngineWriter/);
				assert.match(sql, /allauth_project_engine_binding_allowed/);
				assert.doesNotMatch(sql, /\b(?:INSERT|UPDATE|DELETE|FOR UPDATE)\b/i);
				return { rows: [{ platform, projects }] };
			},
		},
		env,
	);
}

function realm(id, scope, writer, revision) {
	return {
		id,
		environment: scope === "production" ? "production" : "development",
		scope,
		writer,
		revision,
	};
}

test("confirms all active writers only when each supported realm is selected at the matching revision", async () => {
	const result = await inventory([
		realm(development, "development", "allauth", 4),
		realm(internal, "internal", "allauth", 1),
		realm(production, "production", "allauth", 3),
	]);
	assert.equal(result.allWritersOnAllAuth, true);
	assert.deepEqual(result.unmatchedSelections, []);
	assert.deepEqual(
		result.projects.map((project) => project.effectiveWriter),
		["allauth", "allauth", "allauth"],
	);
});

test("reports legacy and unavailable realms separately without declaring writer parity", async () => {
	const result = await inventory(
		[
			realm(development, "development", "legacy", 3),
			realm(internal, "internal", "allauth", 1),
			realm(production, "production", "allauth", 4),
			realm(unregistered, null, "legacy", 0),
		],
		selected,
		{ writer: "legacy", revision: 2 },
	);
	assert.equal(result.allWritersOnAllAuth, false);
	assert.deepEqual(
		result.projects.map(({ effectiveWriter, requiredPreparationRevision }) => [
			effectiveWriter,
			requiredPreparationRevision,
		]),
		[
			["legacy", 3],
			["allauth", 0],
			["unavailable", 3],
			["legacy", 0],
		],
	);
});

test("reports missing realms and wrongly scoped selections", async () => {
	const result = await inventory(
		[realm(production, "production", "allauth", 3)],
		{
			...selected,
			ALLAUTH_PROJECT_ENGINE_DEVELOPMENT_REVISIONS: JSON.stringify({
				[production]: 2,
			}),
		},
	);
	assert.equal(result.allWritersOnAllAuth, false);
	assert.deepEqual(result.unmatchedSelections, [
		{ id: internal, scope: "internal" },
		{ id: production, scope: "development" },
	]);
});

test("rejects an absent or impossible platform writer", async () => {
	await assert.rejects(inventory([], {}, null), /platform issuer writer state/);
	await assert.rejects(
		inventory([], {}, { writer: "allauth", revision: 0 }),
		/platform issuer writer state/,
	);
});

test("recognizes the first native writer on a project provisioned without deployment settings", async () => {
	const created = {
		...realm(development, "development", "allauth", 1),
		nativeFromCreation: true,
	};
	assert.equal((await inventory([created], {})).allWritersOnAllAuth, true);
	assert.equal(
		(await inventory([{ ...created, revision: 3 }], {})).allWritersOnAllAuth,
		false,
	);
	assert.equal(
		(await inventory([{ ...created, scope: null, fenced: true }], {}))
			.allWritersOnAllAuth,
		false,
	);
});

test("accounts for every protected realm at its exact prepared revision", async () => {
	const result = await inventory(
		[
			realm(internal, "internal", "allauth", 1),
			realm(development, "internal", "allauth", 3),
		],
		{
			ALLAUTH_PROJECT_ENGINE_PROTECTED_REVISIONS: JSON.stringify({
				[internal]: 0,
				[development]: 2,
			}),
		},
	);
	assert.equal(result.allWritersOnAllAuth, true);
	assert.deepEqual(result.unmatchedSelections, []);
});
