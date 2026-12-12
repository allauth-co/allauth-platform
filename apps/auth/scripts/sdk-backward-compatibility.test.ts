import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
	projectProxySecret,
	verifiedProjectRequest,
} from "../lib/projects/proxy";
import type { Project } from "../lib/projects/registry";
import {
	sdkArchiveIdentity,
	verifyLocalSdkArchives,
} from "./verify-public-sdk-releases.mjs";

const directory = fileURLToPath(new URL("../public/sdk", import.meta.url));
const published = JSON.parse(
	await readFile(join(directory, "integrity.json"), "utf8"),
) as Record<string, string>;
const origin = "https://app.example";
const environment = {
	BETTER_AUTH_SECRET: "sdk-compatibility-test-only-platform-secret",
};
const project: Project = {
	id: "00000000-0000-4000-8000-000000000043",
	name: "Compatibility fixture",
	slug: "compatibility-fixture",
	schemaName: "allauth_project_00000000000040008000000000000043",
	primaryOrigin: origin,
	origins: [origin],
	applicationId: "00000000-0000-4000-8000-000000000043",
	environment: "development",
	workspaceId: "fixture-workspace",
	brokerClientId: "fixture-broker",
	brokerSecret: "unused",
	proxyVersion: "fixture-version",
	createdBy: "fixture-owner",
	createdAt: new Date(0),
	updatedAt: new Date(0),
};
const cookie = `__Secure-allauth_project_${project.slug}.session_token=legacy-cookie`;
const options = {
	project: project.slug,
	proxySecret: projectProxySecret(project, environment),
	appOrigin: origin,
};
const session = {
	user: {
		id: "legacy-user",
		email: "fixture@example.test",
		name: "Fixture",
		emailVerified: true,
	},
	session: {
		id: "legacy-session",
		userId: "legacy-user",
		createdAt: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 60_000).toISOString(),
	},
};
type NextProxy = (
	request: Request,
	context: { params: Promise<{ all: string[] }> },
) => Promise<Response>;
type ServerSdk = typeof import("../sdk-server/index");
type BrowserSdk = typeof import("../sdk-js/index");

async function checkBrowser(context: TestContext, sdk: BrowserSdk) {
	const previous = Object.getOwnPropertyDescriptor(globalThis, "window");
	Object.defineProperty(globalThis, "window", {
		configurable: true,
		value: { location: { origin }, localStorage: { setItem() {} } },
	});
	context.after(() => {
		if (previous) Object.defineProperty(globalThis, "window", previous);
		else Reflect.deleteProperty(globalThis, "window");
	});
	const received: Request[] = [];
	context.mock.method(
		globalThis,
		"fetch",
		async (input: RequestInfo | URL, init?: RequestInit) => {
			const request = new Request(input, init);
			received.push(request);
			return Response.json(
				request.method === "POST" ? { success: true } : session,
			);
		},
	);
	const client = sdk.createAllAuthClient();
	assert.equal(
		(await client.getSession()).data?.session.id,
		session.session.id,
	);
	assert.equal((await client.signOut()).data?.success, true);
	assert.deepEqual(
		received.map(({ method, url }) => [method, url]),
		[
			["GET", `${origin}/api/allauth/get-session`],
			["POST", `${origin}/api/allauth/sign-out`],
		],
	);
	for (const request of received) {
		assert.equal(request.credentials, "same-origin");
		assert.equal(request.redirect, "error");
		assert.equal(
			request.headers.has("x-allauth-sdk-version"),
			false,
			"browser clients never report React versions",
		);
	}
}

async function checkProxy(
	context: TestContext,
	handler: NextProxy,
	server?: ServerSdk,
) {
	const received: string[] = [];
	context.mock.method(
		globalThis,
		"fetch",
		async (input: RequestInfo | URL, init?: RequestInit) => {
			const verified = await verifiedProjectRequest(
				new Request(input, init),
				project,
				environment,
			);
			const url = new URL(verified.url);
			received.push(url.pathname + url.search);
			assert.equal(verified.headers.get("origin"), origin);
			assert.equal(verified.headers.get("cookie"), cookie);
			return Response.json(
				verified.method === "POST" ? { success: true } : session,
			);
		},
	);
	const headers = { origin, cookie };
	const read = await handler(
		new Request(`${origin}/api/allauth/get-session`, { headers }),
		{ params: Promise.resolve({ all: ["get-session"] }) },
	);
	assert.equal(read.status, 200);
	const sessionBody = (await read.json()) as { session: { id: string } };
	assert.equal(sessionBody.session.id, session.session.id);
	const logout = await handler(
		new Request(`${origin}/api/allauth/sign-out`, {
			method: "POST",
			headers: { ...headers, "content-type": "application/json" },
			body: "{}",
		}),
		{ params: Promise.resolve({ all: ["sign-out"] }) },
	);
	assert.equal(logout.status, 200);
	assert.equal(((await logout.json()) as { success: boolean }).success, true);
	const root = `/api/projects/${project.slug}/auth`;
	assert.deepEqual(received, [`${root}/get-session`, `${root}/sign-out`]);
	if (server) {
		const viewer = await server
			.createAllAuthServer(options)
			.requireSession(new Request(origin, { headers }));
		assert.equal(viewer.user.id, session.user.id);
		assert.equal(received[2], `${root}/get-session?disableRefresh=true`);
	}
}

// Candidates add coverage without substituting for a single retained archive.
await verifyLocalSdkArchives(published, directory);
const archives = new Map(
	Object.keys(published).map((name) => [name, join(directory, name)]),
);
const candidateDirectory = process.env.ALLAUTH_SDK_CANDIDATE_DIR;
if (candidateDirectory) {
	const candidates = (await readdir(candidateDirectory)).filter((name) =>
		name.endsWith(".tgz"),
	);
	assert.ok(candidates.length, "Candidate directory contains no SDK archives.");
	for (const name of candidates) {
		assert.ok(
			!archives.has(name),
			`A candidate cannot replace retained ${name}`,
		);
		archives.set(name, join(candidateDirectory, name));
	}
}

for (const [name, path] of archives) {
	const { family, packageName, version } = sdkArchiveIdentity(name);
	test(`${name} retains its session and sign-out request contract`, async (context) => {
		const folder = await mkdtemp(join(tmpdir(), "allauth-sdk-compatibility-"));
		context.after(() => rm(folder, { recursive: true, force: true }));
		const extracted = spawnSync("tar", ["-xzf", path, "-C", folder]);
		assert.equal(extracted.status, 0);
		const manifest = JSON.parse(
			await readFile(join(folder, "package/package.json"), "utf8"),
		) as {
			name: string;
			version: string;
			exports?: { "."?: { import?: string } };
		};
		assert.equal(manifest.name, packageName);
		assert.equal(manifest.version, version);
		await symlink(
			fileURLToPath(new URL("../node_modules", import.meta.url)),
			join(folder, "node_modules"),
			"dir",
		);
		if (family === "react") {
			const sdk = (await import(
				pathToFileURL(join(folder, "package/next.ts")).href
			)) as {
				createAllAuthProxy: (config: typeof options) => NextProxy;
			};
			return checkProxy(context, sdk.createAllAuthProxy(options));
		}
		assert.equal(manifest.exports?.["."]?.import, "./dist/index.js");
		const entry = pathToFileURL(join(folder, "package/dist/index.js")).href;
		if (family === "js")
			return checkBrowser(context, (await import(entry)) as BrowserSdk);
		assert.equal(family, "server");
		const sdk = (await import(entry)) as ServerSdk;
		const proxy = sdk.createAllAuthProxy(options);
		return checkProxy(context, (request) => proxy(request), sdk);
	});
}
