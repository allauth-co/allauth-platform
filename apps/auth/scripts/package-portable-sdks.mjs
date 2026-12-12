import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
	constants,
	copyFileSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "tsdown";
import ts from "typescript";

const app = fileURLToPath(new URL("../", import.meta.url));
const modules = {
	js: [
		"client-core",
		"client-passkeys",
		"client-query",
		"helpers",
		"oauth-popup",
		"tenant-billing",
	],
	server: [
		"next",
		"broker-two-factor-server",
		"support-server",
		"satellite-server",
		"helpers",
		"oauth-popup",
		"proxy-transport",
	],
};

function copy(from, to) {
	mkdirSync(dirname(to), { recursive: true });
	copyFileSync(from, to, constants.COPYFILE_EXCL);
}

/** Stage a portable release outside the served catalog, with the exact sources used by its bundle. */
export async function stagePackage(kind, destination) {
	assert.ok(Object.hasOwn(modules, kind));
	const folder = "sdk-" + kind;
	const root = join(app, folder);
	const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
	assert.equal(manifest.name, "@allauth/" + kind);
	assert.equal(manifest.private, true);
	assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
	const filename = "allauth-" + kind + "-" + manifest.version + ".tgz";
	const archive = join(destination, filename);
	assert.ok(
		!existsSync(archive) && !existsSync(archive + ".sha256"),
		"Choose a fresh output directory.",
	);
	const stage = mkdtempSync(join(tmpdir(), "allauth-" + kind + "-"));
	try {
		const entry = folder + "/index.ts";
		const sources = [
			entry,
			...(kind === "server" ? ["sdk-server/mcp-resource.ts"] : []),
			...modules[kind].map((name) => "sdk/" + name + ".ts"),
		];
		const inputs = new Map(
			sources.map((source) => [source, readFileSync(join(app, source))]),
		);
		for (const [source, bytes] of inputs) {
			const target = join(stage, "src", source);
			mkdirSync(dirname(target), { recursive: true });
			writeFileSync(target, bytes, { flag: "wx" });
		}
		for (const name of ["package.json", "README.md"])
			copy(join(root, name), join(stage, name));
		await build({
			cwd: app,
			entry: [entry],
			outDir: join(stage, "dist"),
			config: false,
			format: "esm",
			target: "es2022",
			platform: kind === "js" ? "browser" : "neutral",
			clean: false,
			dts: true,
			deps: { neverBundle: ["@simplewebauthn/browser"] },
		});
		for (const [source, bytes] of inputs) {
			assert.deepEqual(
				readFileSync(join(app, source)),
				bytes,
				source + " changed while packaging.",
			);
		}
		for (const name of ["index.js", "index.d.ts"]) {
			const code = readFileSync(join(stage, "dist", name), "utf8");
			for (const dependency of ts.preProcessFile(code).importedFiles) {
				assert.ok(
					kind === "js" && dependency.fileName === "@simplewebauthn/browser",
					"Unexpected runtime or declaration import " + dependency.fileName,
				);
			}
		}
		execFileSync("pnpm", ["pack", "--pack-destination", stage], {
			cwd: stage,
			stdio: "inherit",
		});
		const packed = join(stage, filename);
		const names = execFileSync("tar", ["-tzf", packed], { encoding: "utf8" })
			.trim()
			.split("\n");
		const expected = [
			"package.json",
			"README.md",
			"dist/index.js",
			"dist/index.d.ts",
			...sources.map((source) => "src/" + source),
		];
		assert.deepEqual(
			names.sort(),
			expected.map((name) => "package/" + name).sort(),
		);
		for (const name of expected) {
			const bytes = execFileSync("tar", ["-xOzf", packed, "package/" + name]);
			if (name === "package.json")
				assert.deepEqual(JSON.parse(bytes.toString()), manifest);
			else assert.deepEqual(bytes, readFileSync(join(stage, name)));
		}
		const checksum = createHash("sha256")
			.update(readFileSync(packed))
			.digest("hex");
		copy(packed, archive);
		writeFileSync(archive + ".sha256", checksum + "  " + filename + "\n", {
			flag: "wx",
		});
		console.log("Verified", filename, checksum);
	} finally {
		rmSync(stage, { recursive: true, force: true });
	}
}

if (import.meta.main) {
	const path = process.argv[2];
	assert.ok(path, "Provide an external release candidate directory.");
	const destination = resolve(path);
	mkdirSync(destination, { recursive: true });
	assert.ok(
		!realpathSync(destination).startsWith(
			realpathSync(join(app, "public")) + sep,
		) && realpathSync(destination) !== realpathSync(join(app, "public")),
		"Keep candidates outside public.",
	);
	for (const kind of Object.keys(modules))
		await stagePackage(kind, destination);
}
