// Local, disposable acceptance check for the production build. Requires the root e2e workspace.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import {
	cpSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmdirSync,
	unlinkSync,
} from "node:fs";
import { request } from "node:http";
import { createServer } from "node:https";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { Pool } from "pg";

const requireE2E = createRequire(
	new URL("../../../e2e/integration/package.json", import.meta.url),
);
const { chromium } = createRequire(requireE2E.resolve("@playwright/test"))(
	"playwright",
);
const marker = JSON.parse(
	readFileSync("../../.secrets/local-postgres.json", "utf8"),
);
const url = new URL(marker.DATABASE_URL);
assert.ok(
	marker.container === "allauth-production-test-20261007" &&
		url.hostname === "127.0.0.1" &&
		url.port === "55445",
);
const administrator = new Pool({ connectionString: url.href });
const mode = process.argv.includes("--self-hosted") ? "self-hosted" : "hosted";
const db = "allauth_hosted_" + randomUUID().replaceAll("-", "");
const output = "../../output/assurance/";
mkdirSync(output, { recursive: true });
const directory = mkdtempSync(tmpdir() + "/allauth-acceptance-");
const key = directory + "/key.pem";
const cert = directory + "/cert.pem";
const email = "operator@example.test";
const password = randomUUID();
let app, server, browser, database;
const failed = [];
const backend = mode === "hosted" ? 48139 : 48140;
const run = (program, args, env) =>
	execFileSync(program, args, { env, stdio: ["ignore", "ignore", "inherit"] });
await administrator.query('CREATE DATABASE "' + db + '"');
url.pathname = "/" + db;
try {
	run(
		"openssl",
		[
			"req",
			"-x509",
			"-nodes",
			"-newkey",
			"rsa:2048",
			"-days",
			"1",
			"-subj",
			"/CN=localhost",
			"-out",
			cert,
			"-keyout",
			key,
		],
		process.env,
	);
	server = createServer(
		{ key: readFileSync(key), cert: readFileSync(cert) },
		(req, res) => {
			const upstream = request(
				{
					host: "127.0.0.1",
					port: backend,
					method: req.method,
					path: req.url,
					headers: {
						...req.headers,
						"x-real-ip": "192.0.2.4",
						"x-forwarded-proto": "https",
						"x-forwarded-host": req.headers.host,
					},
				},
				(reply) => {
					res.writeHead(reply.statusCode, reply.headers);
					reply.pipe(res);
				},
			);
			upstream.on("error", () => {
				res.writeHead(502);
				res.end();
			});
			req.pipe(upstream);
		},
	);
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	const origin = "https://127.0.0.1:" + server.address().port;
	const env = {
		PATH: process.env.PATH,
		HOME: process.env.HOME,
		NEXT_TELEMETRY_DISABLED: "1",
		AUTH_RUNTIME: "node",
		DATABASE_URL: url.href,
		ALLAUTH_AUTH_URL: origin,
		ALLAUTH_AUTH_SECRET: randomUUID(),
		SCIM_CREDENTIAL_HASH_SECRET: randomUUID(),
		ALLAUTH_DEPLOYMENT_MODE: mode,
		TRUSTED_ORIGINS: origin,
		ALLAUTH_BILLING_CHECKOUT_ENABLED: "false",
		ALLAUTH_BILLING_ENFORCEMENT_ENABLED: "false",
	};
	run(process.execPath, ["scripts/database.mjs", "migrate"], env);
	run(process.execPath, ["scripts/database.mjs", "migrate"], env);
	run(process.execPath, ["--import", "tsx", "scripts/self-host-bootstrap.ts"], {
		...env,
		ALLAUTH_DEPLOYMENT_MODE: "self-hosted",
		ALLAUTH_INITIAL_ADMIN_EMAIL: email,
		ALLAUTH_INITIAL_ADMIN_PASSWORD: password,
	});
	database = new Pool({ connectionString: url.href });
	// Exercise the standalone server used by the container. Next leaves the
	// two static trees for the deployer to supply. Both modes can run together.
	const standalone = ".next/standalone/apps/auth";
	for (const folder of ["public", ".next/static"]) {
		cpSync(folder, standalone + "/" + folder, {
			recursive: true,
			force: false,
		});
	}
	app = spawn(process.execPath, [standalone + "/server.js"], {
		env: { ...env, HOSTNAME: "127.0.0.1", PORT: String(backend) },
		stdio: ["ignore", "ignore", "inherit"],
	});
	for (let i = 0; i < 80; i++) {
		const response = await fetch(
			"http://127.0.0.1:" + backend + "/api/health",
		).catch(() => null);
		if (response?.ok) break;
		if (app.exitCode !== null || i === 79)
			throw new Error("Production build did not start");
		await delay(250);
	}
	browser = await chromium.launch();
	const context = await browser.newContext({
		ignoreHTTPSErrors: true,
		viewport: { width: 1440, height: 980 },
	});
	await context.route("**/*", (route) =>
		new URL(route.request().url()).origin === origin
			? route.continue()
			: route.abort(),
	);
	const page = await context.newPage();
	page.setDefaultTimeout(9000);
	page.on("pageerror", (error) => {
		failed.push("page error " + error.name);
		console.error("Page error", error.message.slice(0, 130));
	});
	page.on("response", (response) => {
		const path = new URL(response.url()).pathname;
		if (response.status() >= 400) {
			console.log("HTTP", response.status(), path);
			failed.push(path);
		}
	});
	const go = async (path, expectWorkspaces = false) => {
		const response = await page.goto(origin + path, {
			waitUntil: "domcontentloaded",
		});
		assert.ok(response.ok(), "Route rejected: " + path.split("?")[0]);
		// Access changes can cause a second navigation after the original document
		// loads. Observe the redirected workspace list while background requests run.
		if (expectWorkspaces) {
			await page.waitForURL(
				(url) => url.origin === origin && url.pathname === "/admin/workspaces",
			);
			await page
				.getByRole("heading", { name: "Browser fixture", exact: true })
				.waitFor();
		} else {
			await page.waitForLoadState("networkidle");
		}
	};
	await go("/sign-in");
	await page.locator("#email").fill(email);
	await page.locator("#password").fill(password);
	const login = page.waitForResponse((r) => r.url().endsWith("/sign-in/email"));
	await page.locator('form button[type="submit"]').click();
	assert.equal((await login).status(), 200);
	await page.waitForURL((url) => url.pathname !== "/sign-in");
	console.log("Signed in with the browser", mode);
	const api = async (path, body) => {
		const response = await context.request.post(origin + path, {
			data: body,
			headers: { origin },
		});
		assert.equal(
			response.status(),
			201,
			path + " returned " + response.status(),
		);
		return response.json();
	};
	const { workspace } = await api("/api/workspaces", {
		name: "Browser fixture",
		slug: "browser-fixture",
	});
	const workspaceId = workspace.id;
	const common = {
		name: "Example Workspace App",
		slug: "browser-project",
		primaryOrigin: "https://app.example.test",
		origins: [],
		workspaceId,
	};
	const { project } = await api("/api/admin/projects", common);
	const { project: dev } = await api("/api/admin/projects", {
		...common,
		slug: "browser-development",
		applicationId: project.applicationId,
		environment: "development",
		primaryOrigin: "http://localhost:3401",
	});
	const query = "?project=" + dev.slug + "&workspace=" + workspaceId;
	for (const item of [
		"",
		"workspaces",
		"notifications",
		"projects",
		"platform/services",
		"platform/workspaces",
		"overview",
		"applications",
		"audit-logs",
		"configure",
		"configure/organizations",
		"domains",
		"integrations",
		"organizations",
		"plugins",
		"security",
		"sessions",
		"settings",
		"setup-guide",
		"users",
		"webhooks",
	]) {
		const path = "/admin" + (item ? "/" + item : "");
		const suffix =
			item === "projects"
				? "?workspace=" + workspaceId
				: !item ||
						item.startsWith("platform/") ||
						["workspaces", "notifications"].includes(item)
					? ""
					: query;
		await go(path + suffix, item === "");
		assert.equal(
			new URL(page.url()).pathname,
			item ? path : "/admin/workspaces",
		);
		const text = await page.locator("body").innerText();
		console.log(
			item || "admin",
			new URL(page.url()).pathname,
			(await page.locator("h1,h2").allTextContents()).slice(0, 4).join(" / "),
		);
		if (
			/application error|internal server error|could not (be )?load|something went wrong|cannot be loaded/i.test(
				text,
			)
		)
			failed.push("Error rendering " + item);
		if (item === "audit-logs") {
			for (const channel of ["Email", "SMS"]) {
				const query = page.waitForResponse((response) =>
					response.url().includes("/control/logs/delivery?"),
				);
				await page
					.locator(".console-subtabs")
					.getByText(channel, { exact: true })
					.click();
				assert.equal((await query).status(), 200);
				await page
					.getByText("No " + channel + " attempts match this view.")
					.waitFor();
			}
		}
		if (item === "integrations" || item === "platform/services") {
			await page.getByRole("heading", { name: "Monthly usage" }).waitFor();
			await page.screenshot({
				path: output + mode + "-" + item.replace("/", "-") + ".png",
				fullPage: true,
			});
			assert.equal(await page.locator('input[name="sms"]').isDisabled(), true);
			if (item === "platform/services") {
				assert.equal(
					await page.locator('input[name="smsfree"]').count(),
					mode === "hosted" ? 1 : 0,
				);
				if (mode === "hosted") {
					for (const [field, value] of [
						["smsfree", 1],
						["smspro", 2],
						["smstotal", 3],
					])
						await page
							.locator('input[name="' + field + '"]')
							.fill(String(value));
					const change = page.waitForResponse(
						(r) =>
							r.url().endsWith("/platform/services") &&
							r.request().method() === "PATCH",
					);
					await page.getByRole("button", { name: "Save budgets" }).click();
					assert.equal((await change).status(), 200);
					await go(path);
					assert.equal(
						await page.locator('input[name="smspro"]').inputValue(),
						"2",
					);
				}
			}
		}
	}
	await go(
		"/admin/integrations?project=" + project.slug + "&workspace=" + workspaceId,
	);
	await page.getByRole("heading", { name: "Monthly usage" }).waitFor();
	// Administrative reads alone must leave the two empty environments removable.
	await go("/admin/projects?workspace=" + workspaceId);
	await page
		.getByRole("button", { name: "Remove application " + common.name })
		.first()
		.click();
	const confirm = page.locator("#confirm-application-removal");
	await confirm.waitFor();
	const remove = page.getByRole("button", {
		name: "Permanently remove application",
	});
	assert.equal(await remove.isDisabled(), true);
	await confirm.fill(common.name);
	const deleted = page.waitForResponse(
		(r) => r.request().method() === "DELETE",
	);
	await remove.click();
	assert.ok((await deleted).ok());
	assert.equal(
		(
			await database.query(
				'SELECT id FROM public."allauthProject" WHERE "applicationId"=$1',
				[project.applicationId],
			)
		).rowCount,
		0,
	);
	console.log("Confirmed owner removal of both empty environments");
	const { project: saved } = await api("/api/admin/projects", {
		...common,
		name: "Subscription Demo",
		slug: "billing-demo",
		environment: "development",
		primaryOrigin: "http://localhost:3411",
	});
	const appSettings =
		"/admin/integrations?project=" + saved.slug + "&workspace=" + workspaceId;
	await go(appSettings);
	await page.locator('[name="popup"]').check();
	const savedPopup = page.waitForResponse(
		(r) =>
			r.request().method() === "PATCH" &&
			r.url().endsWith("/oauth-integrations"),
	);
	await page.getByRole("button", { name: "Save OAuth settings" }).click();
	assert.equal((await savedPopup).status(), 200);
	const select = page.getByLabel("Billing provider");
	for (const value of [
		"creem",
		"commet",
		"polar",
		"chargebee",
		"autumn",
		"stripe",
	]) {
		await select.selectOption(value);
		await page.getByText("Subscription plans", { exact: true }).waitFor();
	}
	await page.getByLabel("Enable customer billing").check();
	await page.getByLabel("Billing accounts").selectOption("both");
	const fakeKey = "sk_test_" + randomUUID();
	await page.getByLabel("Stripe API key").fill(fakeKey);
	await page.getByLabel("Webhook signing secret").fill("whsec_" + randomUUID());
	await page.getByRole("button", { name: "Add plan" }).click();
	await page.getByLabel("App code").fill("standard");
	await page.getByLabel("Display name").fill("Standard");
	await page.getByLabel("Recurring price ID").fill("price_fixture");
	await page.getByLabel("Enable Dub signup attribution").check();
	await page.getByLabel("Dub API token").fill("test_" + randomUUID());
	const billing = page.waitForResponse(
		(r) =>
			r.request().method() === "PATCH" && r.url().endsWith("/tenant-billing"),
	);
	await page.getByRole("button", { name: "Save integrations" }).click();
	const update = await billing;
	assert.equal(update.status(), 200);
	assert.ok(!(await update.text()).includes(fakeKey));
	await go(appSettings);
	assert.equal(await select.inputValue(), "stripe");
	assert.equal(await page.getByLabel("Stripe API key").inputValue(), "");
	assert.equal(await page.getByLabel("Billing accounts").inputValue(), "both");
	assert.ok(await page.locator('[name="popup"]').isChecked());
	assert.ok(await page.getByLabel("Enable Dub signup attribution").isChecked());
	await go("/admin/projects?workspace=" + workspaceId);
	await page
		.getByRole("button", { name: "Remove application Subscription Demo" })
		.click();
	await page.getByText(/Only unused applications/).waitFor();
	assert.equal(await confirm.count(), 0);
	console.log(
		"Saved OAuth, Stripe and Dub settings, verified redaction and protected configured app",
	);
	// The already signed-in browser must see changes of authority immediately.
	await database.query(`UPDATE public."user" SET role='user' WHERE email=$1`, [
		email,
	]);
	await go(appSettings);
	assert.equal(await select.isEnabled(), true);
	await go("/admin/platform/services", true);
	assert.equal(new URL(page.url()).pathname, "/admin/workspaces");
	const replacement = randomUUID();
	await database.query(
		`INSERT INTO public."user"(id,name,email,"emailVerified") VALUES ($1,'Owner','owner@example.test',true)`,
		[replacement],
	);
	await database.query(
		`INSERT INTO public."allauthWorkspaceMember"(id,"userId","workspaceId",role) VALUES ($1,$2,$3,'owner')`,
		[randomUUID(), replacement, workspaceId],
	);
	const changeRole = async (role) =>
		database.query(
			`UPDATE public."allauthWorkspaceMember" SET role=$1 WHERE "workspaceId"=$2 AND "userId"<>$3`,
			[role, workspaceId, replacement],
		);
	await changeRole("admin");
	await go(appSettings);
	assert.equal(await select.isDisabled(), true);
	await go("/admin/projects?workspace=" + workspaceId);
	assert.equal(
		await page
			.getByRole("button", { name: "Remove application Subscription Demo" })
			.count(),
		0,
	);
	await changeRole("member");
	await go(appSettings, true);
	assert.equal(new URL(page.url()).pathname, "/admin/workspaces");
	console.log(
		"Owner, administrator and member visibility checked on an existing browser session",
	);
	assert.deepEqual(failed, []);
} finally {
	await browser?.close();
	if (app && app.exitCode === null) {
		app.kill("SIGTERM");
		await once(app, "exit");
	}
	server?.close();
	await database?.end();
	try {
		await administrator.query('DROP DATABASE "' + db + '"');
	} finally {
		await administrator.end();
		for (const file of [cert, key]) {
			try {
				unlinkSync(file);
			} catch {}
		}
		rmdirSync(directory);
	}
}
