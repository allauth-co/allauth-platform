import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = fileURLToPath(new URL("../", import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const framework = /^(?:better-auth(?:\/|$)|@better-auth(?:-ui)?\/)/;
for (const group of [
	"dependencies",
	"devDependencies",
	"optionalDependencies",
	"peerDependencies",
]) {
	for (const name of Object.keys(manifest[group] ?? {})) {
		assert.ok(!framework.test(name), `Remove service dependency ${name}`);
	}
}
const lockfile = readFileSync(join(root, "pnpm-lock.yaml"), "utf8");
assert.doesNotMatch(
	lockfile,
	/(?:^|[\s'"/(])(?:better-auth@|@better-auth(?:-ui)?\/)/m,
	"The service lockfile contains a retired authentication package",
);

function files(directory) {
	return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
		const path = join(directory, entry.name);
		return entry.isDirectory() ? files(path) : [path];
	});
}

const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");
const operatorScripts = Array.from(
	dockerfile.matchAll(/\/app\/apps\/auth\/(scripts\/[\w-]+\.mjs)\s/g),
	(match) => match[1],
);
const queue = [
	...files(join(root, "app")).filter((path) => /\.tsx?$/.test(path)),
	...[
		"proxy.ts",
		"instrumentation.ts",
		"scripts/avatar-cleanup.ts",
		"scripts/avatar-cleanup-runner.ts",
		"scripts/self-host-bootstrap.ts",
		...operatorScripts,
	].map((path) => join(root, path)),
];
const visited = new Set();
// Follow executable dependencies, including barrel exports and literal dynamic imports.
for (let i = 0; i < queue.length; i++) {
	const path = queue[i];
	if (visited.has(path)) continue;
	visited.add(path);
	const source = ts.createSourceFile(
		path,
		readFileSync(path, "utf8"),
		ts.ScriptTarget.Latest,
		true,
	);
	function check(specifier) {
		assert.ok(
			!framework.test(specifier),
			`${relative(root, path)} loads ${specifier}`,
		);
		const base = specifier.startsWith("@/")
			? resolve(root, specifier.slice(2))
			: specifier.startsWith(".")
				? resolve(dirname(path), specifier)
				: undefined;
		if (!base) return;
		const module = ["", ".ts", ".tsx", ".js", ".mjs", "/index.ts", "/index.tsx"]
			.map((suffix) => base + suffix)
			.find(
				(candidate) => existsSync(candidate) && statSync(candidate).isFile(),
			);
		if (module && /\.(?:jsx?|tsx?|mjs)$/.test(module)) queue.push(module);
	}
	function visit(node) {
		if (
			(ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
			node.moduleSpecifier
		) {
			const clause = node.importClause;
			if (clause?.isTypeOnly || node.isTypeOnly) return;
			const named = (clause?.namedBindings ?? node.exportClause)?.elements;
			if (
				named?.length &&
				named.every((item) => item.isTypeOnly) &&
				!clause?.name
			)
				return;
			check(node.moduleSpecifier.text);
		}
		if (
			ts.isCallExpression(node) &&
			node.arguments.length > 0 &&
			ts.isStringLiteralLike(node.arguments[0])
		) {
			const dynamicImport =
				node.expression.kind === ts.SyntaxKind.ImportKeyword;
			if (
				dynamicImport ||
				(ts.isIdentifier(node.expression) && node.expression.text === "require")
			)
				check(node.arguments[0].text);
		}
		ts.forEachChild(node, visit);
	}
	visit(source);
}
console.log(
	`Verified ${visited.size} AllAuth runtime source files and the service lockfile.`,
);
