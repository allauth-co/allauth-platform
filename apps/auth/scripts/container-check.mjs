import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHmac, randomUUID } from "node:crypto";
import { setTimeout } from "node:timers/promises";
import { promisify } from "node:util";

const execute = promisify(execFile);
const image = process.argv[2] || "allauth-auth:railway";
const suffix = randomUUID().slice(0, 8);
const network = `allauth-container-check-${suffix}`;
const database = `${network}-db`;
const application = `${network}-app`;
const recovery = `${network}-recovery`;
const password = randomUUID();
const authSecret = randomUUID();
const variables = [
	"-e",
	"ALLAUTH_DEPLOYMENT_MODE=self-hosted",
	"-e",
	`DATABASE_URL=postgresql://postgres:${password}@${database}:5432/allauth`,
	"-e",
	`ALLAUTH_AUTH_SECRET=${authSecret}`,
	"-e",
	`SCIM_CREDENTIAL_HASH_SECRET=${randomUUID()}`,
	"-e",
	"ALLAUTH_AUTH_URL=https://allauth.co",
];
async function docker(args) {
	try {
		return (
			await execute("docker", args, { maxBuffer: 4 * 1024 * 1024 })
		).stdout.trim();
	} catch (error) {
		throw new Error(error.stderr?.trim() || "Docker check command failed");
	}
}
async function waitForDatabase() {
	for (let attempt = 0; attempt < 30; attempt++) {
		try {
			await docker([
				"exec",
				database,
				"pg_isready",
				"-U",
				"postgres",
				"-d",
				"allauth",
			]);
			return;
		} catch {
			await setTimeout(1000);
		}
	}
	throw new Error("The isolated test database did not start");
}
async function query(sql, target = "allauth") {
	return docker([
		"exec",
		database,
		"psql",
		"-U",
		"postgres",
		"-d",
		target,
		"-v",
		"ON_ERROR_STOP=1",
		"-tAX",
		"-c",
		sql,
	]);
}

async function startApplication(name, environment) {
	await docker([
		"run",
		"-d",
		"--name",
		name,
		"--network",
		network,
		"-p",
		"127.0.0.1::3000",
		...environment,
		image,
	]);
	const origin = `http://${await docker(["port", name, "3000/tcp"])}`;
	for (let attempt = 0; attempt < 30; attempt++) {
		try {
			await fetch(`${origin}/api/health`, {
				signal: AbortSignal.timeout(5000),
			});
			return origin;
		} catch {
			await setTimeout(1000);
		}
	}
	throw new Error("The standalone server did not start");
}

// All source records, the archive, and the restored copy belong only to this run.
async function checkRecovery({
	headers,
	userId,
	workspaceId,
	schema,
	developmentSchema,
}) {
	const target = "allauth_restorecheck";
	const archive = "/tmp/allauth-fixture.dump";
	const admin = ["exec", database];
	await docker([
		...admin,
		"pg_dump",
		"-U",
		"postgres",
		"-d",
		"allauth",
		"-Fc",
		"-f",
		archive,
	]);
	await docker([
		...admin,
		"createdb",
		"-U",
		"postgres",
		"-T",
		"template0",
		target,
	]);
	await docker([
		...admin,
		"pg_restore",
		"-U",
		"postgres",
		"-d",
		target,
		"--single-transaction",
		"--exit-on-error",
		archive,
	]);
	const restored = variables.map((value) =>
		value.startsWith("DATABASE_URL=")
			? value.replace(/\/allauth$/, "/" + target)
			: value,
	);
	await docker([
		"run",
		"--rm",
		"--network",
		network,
		...restored,
		image,
		"node",
		"scripts/database.mjs",
		"migrate",
	]);
	const origin = await startApplication(recovery, restored);
	assert.equal(
		(await fetch(origin + "/api/health")).status,
		200,
		"Restored migrations must be ready",
	);
	const session = await fetch(origin + "/api/auth/get-session", { headers });
	assert.equal(session.status, 200);
	assert.equal(
		(await session.json())?.user.id,
		userId,
		"The recovered session must still validate",
	);
	assert.equal(
		await query(
			`SELECT COUNT(*) FROM public."allauthProject" p
		 JOIN public."allauthWorkspaceMember" m ON m."workspaceId"=p."workspaceId"
		 WHERE p."workspaceId"='${workspaceId}' AND m."userId"='${userId}' AND m.role='owner'
		 AND p."schemaName" IN ('${schema}', '${developmentSchema}')`,
			target,
		),
		"2",
		"Both restored environments must still belong to the original owner",
	);
	for (const realm of [schema, developmentSchema]) {
		assert.equal(
			await query(`SELECT count(*) FROM "${realm}"."user"`, target),
			"0",
		);
		assert.equal(
			await query(
				`SELECT count(*) FROM "${realm}"."allauthMigrations"
			WHERE name IN ('030-auth-methods.sql', '031-travel.sql', '033-registration.sql', '034-machine-identities.sql', '035-agent-task-consent.sql', '036-organization-enrollment.sql', '038-project-session-security.sql', '039-jwt-templates.sql', '040-session-tasks.sql', '042-profile-emails.sql', '045-workspace-operators.sql', '046-phone-proof.sql', '047-registration-delivery.sql', '049-authentication-attempts.sql', '050-machine-signing.sql', '051-enrollment-proofs.sql')`,
				target,
			),
			"16",
		);
	}
	// Exercise writes only on the disposable recovered copy. Reading reports
	// creates management throttle counters but no end-user records.
	const jsonHeaders = { ...headers, "content-type": "application/json" };
	const name = "Recovery trial";
	const created = await fetch(origin + "/api/admin/projects", {
		method: "POST",
		headers: jsonHeaders,
		body: JSON.stringify({
			name,
			slug: "recovery-" + suffix,
			primaryOrigin: "https://recovery.fixture.example",
			origins: [],
			workspaceId,
		}),
	});
	assert.equal(created.status, 201);
	const { project } = await created.json();
	for (const route of [
		"overview",
		"security",
		"logs/delivery?channel=email",
		"logs/delivery?channel=sms",
	]) {
		const report = await fetch(
			`${origin}${project.authPath}/control/${route}`,
			{ headers },
		);
		assert.equal(report.status, 200, "Packaged report " + route);
	}
	const removal = `${origin}/api/workspaces/${workspaceId}/applications/${project.applicationId}`;
	const preview = await fetch(removal, { headers });
	assert.equal(preview.status, 200);
	const { blocked, revision } = await preview.json();
	assert.equal(
		blocked,
		null,
		"Browsing reports must leave an empty application removable",
	);
	const removed = await fetch(removal, {
		method: "DELETE",
		headers: jsonHeaders,
		body: JSON.stringify({ confirmation: name, revision }),
	});
	assert.equal(removed.status, 200);
	assert.equal(
		await query('SELECT COUNT(*) FROM public."allauthProject"', target),
		"2",
	);
	assert.equal(
		await query('SELECT COUNT(*) FROM public."allauthProject"'),
		"2",
	);
}
async function checkProjectProvisioning(origin) {
	// Bootstrap and sign in against this run's disposable PostgreSQL database.
	const email = "container-fixture@example.invalid";
	const administratorPassword = randomUUID();
	await docker([
		"run",
		"--rm",
		"--network",
		network,
		...variables,
		"-e",
		"ALLAUTH_INITIAL_ADMIN_EMAIL=" + email,
		"-e",
		"ALLAUTH_INITIAL_ADMIN_NAME=Container Fixture",
		"-e",
		"ALLAUTH_INITIAL_ADMIN_PASSWORD=" + administratorPassword,
		image,
		"node",
		"scripts/self-host/bootstrap.mjs",
	]);
	const browser = { origin: "https://allauth.co", "x-real-ip": "192.0.2.44" };
	const signIn = await fetch(origin + "/api/auth/sign-in/email", {
		method: "POST",
		headers: { ...browser, "content-type": "application/json" },
		body: JSON.stringify({ email, password: administratorPassword }),
	});
	assert.equal(
		signIn.status,
		200,
		"The packaged administrator bootstrap must create a working credential",
	);
	const { user } = await signIn.json();
	assert.equal(user.email, email);
	assert.equal(user.role, "admin");
	assert.match(user.id, /^[a-f0-9-]{36}$/);
	const userId = user.id;
	const cookie = signIn.headers
		.getSetCookie()
		.map((value) => value.split(";")[0])
		.join("; ");
	assert.match(cookie, /__Secure-better-auth\.session_token=/);
	const headers = { ...browser, cookie };
	const owner = await fetch(origin + "/api/auth/get-session", { headers });
	assert.equal(owner.status, 200);
	assert.equal((await owner.json())?.user.id, userId);

	// Reuse a separately persisted, pre-upgrade session with its historical cookie signature.
	const previousToken = randomUUID() + randomUUID();
	await query(
		`INSERT INTO public."session" (id,"expiresAt",token,"updatedAt","userId") VALUES ('${randomUUID()}',NOW()+INTERVAL '10 minutes','${previousToken}',NOW(),'${userId}')`,
	);
	const signature = createHmac("sha256", authSecret)
		.update(previousToken)
		.digest("base64");
	const previousCookie =
		"__Secure-better-auth.session_token=" +
		encodeURIComponent(previousToken + "." + signature);
	const previous = await fetch(origin + "/api/auth/get-session", {
		headers: { ...browser, cookie: previousCookie },
	});
	assert.equal(previous.status, 200);
	assert.equal(
		(await previous.json())?.user.id,
		userId,
		"An existing signed platform session must survive the upgrade",
	);
	const jsonHeaders = { ...headers, "content-type": "application/json" };
	const workspaceResponse = await fetch(`${origin}/api/workspaces`, {
		method: "POST",
		headers: jsonHeaders,
		body: JSON.stringify({
			name: "Container Fixture",
			slug: `container-workspace-${suffix}`,
		}),
	});
	assert.equal(
		workspaceResponse.status,
		201,
		"Create an explicit owner workspace before provisioning an application",
	);
	const { workspace } = await workspaceResponse.json();
	assert.match(workspace.id, /^[a-f\d-]{36}$/);
	const slug = `container-fixture-${suffix}`;
	const projectResponse = await fetch(`${origin}/api/admin/projects`, {
		method: "POST",
		headers: jsonHeaders,
		body: JSON.stringify({
			name: "Container Fixture",
			slug,
			primaryOrigin: "https://app.fixture.example",
			origins: [],
			workspaceId: workspace.id,
		}),
	});
	assert.equal(
		projectResponse.status,
		201,
		"The compiled project route must provision all packaged runtime migrations",
	);
	const { project } = await projectResponse.json();
	assert.equal(project.slug, slug);
	assert.equal(project.primaryOrigin, "https://app.fixture.example");
	assert.match(project.id, /^[a-f\d-]{36}$/);
	assert.equal(project.applicationId, project.id);
	assert.equal(project.environment, "production");
	const schema = await query(
		`SELECT "schemaName" FROM public."allauthProject" WHERE id='${project.id}'`,
	);
	assert.match(schema, /^allauth_project_[a-f\d]{32}$/);
	assert.equal(
		await query(
			`SELECT COUNT(*) FROM "${schema}"."allauthMigrations" WHERE name='005-free-plugins.sql' AND length(checksum)=64`,
		),
		"1",
		"The free-plugin migration must be present in a new tenant's ledger",
	);
	for (const name of [
		"006-analytics.sql",
		"007-auth-configuration.sql",
		"008-application-environments.sql",
		"030-auth-methods.sql",
		"031-travel.sql",
		"033-registration.sql",
		"034-machine-identities.sql",
		"035-agent-task-consent.sql",
		"036-organization-enrollment.sql",
		"038-project-session-security.sql",
		"039-jwt-templates.sql",
		"040-session-tasks.sql",
		"042-profile-emails.sql",
		"045-workspace-operators.sql",
		"046-phone-proof.sql",
		"047-registration-delivery.sql",
		"049-authentication-attempts.sql",
		"050-machine-signing.sql",
		"051-enrollment-proofs.sql",
	]) {
		assert.equal(
			await query(
				`SELECT COUNT(*) FROM "${schema}"."allauthMigrations" WHERE name='${name}' AND length(checksum)=64`,
			),
			"1",
			`${name} must be packaged for a fresh environment`,
		);
	}
	for (const name of [
		"027-application-removal.sql",
		"028-tenant-billing.sql",
		"029-managed-services.sql",
		"032-oauth-integrations.sql",
		"037-tenant-subscription-terms.sql",
		"043-tenant-revenue.sql",
	]) {
		assert.equal(
			await query(
				`SELECT COUNT(*) FROM public."allauthMigrations" WHERE name='${name}'`,
			),
			"1",
		);
		assert.equal(
			await query(
				`SELECT COUNT(*) FROM "${schema}"."allauthMigrations" WHERE name='${name}'`,
			),
			"0",
		);
	}
	const developmentResponse = await fetch(`${origin}/api/admin/projects`, {
		method: "POST",
		headers: jsonHeaders,
		body: JSON.stringify({
			name: "Container Fixture",
			slug: `${slug}-dev`,
			primaryOrigin: "http://localhost:3300",
			origins: [],
			applicationId: project.applicationId,
			environment: "development",
			workspaceId: workspace.id,
		}),
	});
	assert.equal(
		developmentResponse.status,
		201,
		"A sibling environment must provision a separate realm",
	);
	const { project: development } = await developmentResponse.json();
	assert.equal(development.applicationId, project.applicationId);
	assert.equal(development.environment, "development");
	const developmentSchema = await query(
		`SELECT "schemaName" FROM public."allauthProject" WHERE id='${development.id}'`,
	);
	assert.notEqual(developmentSchema, schema);
	assert.match(developmentSchema, /^allauth_project_[a-f\d]{32}$/);
	assert.equal(
		await query(`SELECT COUNT(*) FROM "${developmentSchema}"."user"`),
		"0",
	);
	const duplicateEnvironment = await fetch(`${origin}/api/admin/projects`, {
		method: "POST",
		headers: jsonHeaders,
		body: JSON.stringify({
			name: "Duplicate",
			slug: `${slug}-duplicate`,
			primaryOrigin: "http://localhost:3301",
			origins: [],
			applicationId: project.applicationId,
			environment: "development",
			workspaceId: workspace.id,
		}),
	});
	assert.equal(
		duplicateEnvironment.status,
		409,
		"Each application may have only one realm per environment",
	);
	assert.equal(
		await query('SELECT COUNT(*) FROM public."allauthProject"'),
		"2",
		"Rejected duplicate environments must roll back",
	);
	const policyResponse = await fetch(
		`${origin}/api/admin/configuration?project=${slug}`,
		{ headers },
	);
	assert.equal(
		policyResponse.status,
		200,
		"The packaged console must read scoped authentication policy",
	);
	const policyBody = await policyResponse.json();
	assert.equal(policyBody.policy.emailAndPasswordEnabled, true);
	const analyticsResponse = await fetch(
		`${origin}${project.authPath}/control/analytics?entity=users&range=7d&bucket=day`,
		{ headers },
	);
	assert.equal(
		analyticsResponse.status,
		200,
		"The compiled analytics route must use the isolated realm",
	);
	const analyticsBody = await analyticsResponse.json();
	assert.equal(analyticsBody.entity, "users");
	for (const table of [
		"deviceCode",
		"walletAddress",
		"agentHost",
		"agent",
		"agentCapabilityGrant",
		"approvalRequest",
	]) {
		assert.equal(
			await query(
				`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${schema}' AND table_name='${table}'`,
			),
			"1",
			`A new tenant must have the ${table} plugin table`,
		);
	}
	assert.equal(
		await query(
			`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='${schema}' AND table_name='user' AND column_name IN ('username','displayUsername','isAnonymous')`,
		),
		"3",
		"A new tenant must have the native free-plugin user fields",
	);
	assert.equal(
		await query(`SELECT COUNT(*) FROM "${schema}"."user"`),
		"0",
		"A fresh project must not copy platform users",
	);
	assert.equal(
		await query(`SELECT COUNT(*) FROM "${schema}"."session"`),
		"0",
		"A fresh project must not copy platform sessions",
	);
	assert.equal(
		await query('SELECT COUNT(*) FROM public."user"'),
		"1",
		"Provisioning must preserve the isolated platform fixture",
	);
	const config = await fetch(`${origin}${project.authPath}/sdk/config`, {
		headers: { "x-real-ip": "192.0.2.44" },
	});
	assert.equal(
		config.status,
		200,
		"The newly provisioned realm must load its packaged native plugins",
	);
	const { branding, ...capabilities } = await config.json();
	for (const [key, value] of Object.entries({
		emailPassword: true,
		google: false,
		organizations: true,
		twoFactor: true,
	}))
		assert.equal(
			capabilities[key],
			value,
			`Retained SDK capability ${key} remains compatible`,
		);
	assert.deepEqual(
		branding,
		{
			name: "Container Fixture",
			supportEmail: null,
			logoUrl: null,
			logoDarkUrl: null,
			faviconUrl: null,
			primaryColor: "#315bff",
			darkPrimaryColor: "#7892ff",
			showPoweredBy: true,
		},
		"A new application must expose shared default branding before its first settings write",
	);
	assert.equal(config.headers.get("cache-control"), "no-store");
	const tenantSession = await fetch(
		`${origin}${project.authPath}/get-session`,
		{ headers },
	);
	assert.equal(tenantSession.status, 200);
	assert.equal(
		await tenantSession.json(),
		null,
		"A platform cookie must never become a tenant session",
	);
	const retainedOwner = await fetch(`${origin}/api/auth/get-session`, {
		headers,
	});
	assert.equal(
		(await retainedOwner.json())?.user.id,
		userId,
		"Realm initialization must preserve platform authentication",
	);
	assert.equal(
		(await fetch(origin + "/api/health")).status,
		200,
		"Provisioned environments must be ready before backup",
	);
	await checkRecovery({
		headers: { ...browser, cookie: previousCookie },
		userId,
		workspaceId: workspace.id,
		schema,
		developmentSchema,
	});
}
try {
	const bundled = await docker([
		"run",
		"--rm",
		"--entrypoint",
		"find",
		image,
		"/app",
		"(",
		"-path",
		"*/node_modules/better-auth",
		"-o",
		"-path",
		"*/node_modules/@better-auth",
		"-o",
		"-path",
		"*/node_modules/@better-auth-ui",
		"-o",
		"-path",
		"*/packages/better-auth",
		")",
		"-print",
	]);
	assert.equal(
		bundled,
		"",
		"The production image must contain only the AllAuth authentication runtime",
	);
	await docker(["network", "create", network]);
	await docker([
		"run",
		"-d",
		"--name",
		database,
		"--network",
		network,
		"-e",
		`POSTGRES_PASSWORD=${password}`,
		"-e",
		"POSTGRES_DB=allauth",
		"postgres:18-alpine",
	]);
	await waitForDatabase();
	const origin = await startApplication(application, variables);
	const notMigrated = await fetch(`${origin}/api/health`);
	assert.equal(
		notMigrated.status,
		503,
		"An unmigrated database must not be ready",
	);
	assert.deepEqual(await notMigrated.json(), { status: "unavailable" });
	await docker([
		"run",
		"--rm",
		"--network",
		network,
		...variables,
		image,
		"node",
		"scripts/database.mjs",
		"migrate",
	]);
	const ready = await fetch(`${origin}/api/health`);
	assert.equal(ready.status, 200, "The migrated database must be ready");
	assert.deepEqual(await ready.json(), { status: "ok" });
	assert.equal(ready.headers.get("cache-control"), "no-store");
	const signIn = await fetch(`${origin}/sign-in`);
	assert.equal(signIn.status, 200);
	const html = await signIn.text();
	assert.match(html, /AllAuth/);
	const localAsset = html.match(/src="(\/_next\/static\/[^\"]+)"/);
	assert.ok(
		localAsset,
		"The sign-in page must include a compiled client asset",
	);
	assert.equal((await fetch(new URL(localAsset[1], origin))).status, 200);
	const session = await fetch(`${origin}/api/auth/get-session`);
	assert.equal(
		session.status,
		200,
		"The packaged AllAuth issuer must execute in the image",
	);
	assert.equal(await session.json(), null);
	await checkProjectProvisioning(origin);
	await docker([
		"exec",
		database,
		"psql",
		"-U",
		"postgres",
		"-d",
		"allauth",
		"-c",
		"UPDATE \"allauthMigrations\" SET checksum = 'wrong'",
	]);
	assert.equal(
		(await fetch(`${origin}/api/health`)).status,
		503,
		"A mismatched schema must not be ready",
	);
	console.log(
		"Self-hosted container checks passed for readiness before/after migration, checksum mismatch, sign-in page, static asset, AllAuth runtime, administrator bootstrap and sign-in, existing session compatibility, workspace ownership, packaged migrations, isolated application environments, duplicate-environment rollback, scoped configuration, analytics, backup and restore with migration replay, and owner removal of an empty application after browsing reports.",
	);
} finally {
	await docker(["rm", "-f", "-v", recovery, application, database]).catch(
		() => {},
	);
	await docker(["network", "rm", network]).catch(() => {});
}
