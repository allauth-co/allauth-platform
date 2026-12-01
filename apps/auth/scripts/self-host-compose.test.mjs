import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	cpSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const compose = new URL("../../../compose.self-host.yml", import.meta.url);
const example = new URL(
	"../../../deploy/self-host/.env.example",
	import.meta.url,
);
const domain = "login.fixture.example";
const secret = "fixture-self-host-previously-installed-signing-secret";
const existing = `ALLAUTH_DOMAIN=${domain}\nPOSTGRES_PASSWORD=local-database-fixture\nBETTER_AUTH_SECRET=${secret}`;

function render(t, dotenv) {
	const dir = mkdtempSync(join(tmpdir(), "allauth-self-host-compose-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	cpSync(compose, join(dir, "compose.self-host.yml"));
	writeFileSync(join(dir, ".env.self-host"), dotenv, { mode: 0o600 });
	return spawnSync(
		"docker",
		[
			"compose",
			"--env-file",
			".env.self-host",
			"-f",
			"compose.self-host.yml",
			"--profile",
			"https",
			"config",
			"--format",
			"json",
		],
		{
			cwd: dir,
			env: { PATH: process.env.PATH, HOME: process.env.HOME },
			encoding: "utf8",
		},
	);
}

test("the shipped dotenv and Compose template start a new instance with first-party settings", (t) => {
	const dotenv = readFileSync(example, "utf8")
		.replace("auth.example.com", domain)
		.replace("replace-with-at-least-32-random-bytes", secret);
	const config = render(t, dotenv);
	assert.equal(config.status, 0, config.stderr);
	const services = JSON.parse(config.stdout).services;
	assert.equal(services.auth.environment.ALLAUTH_AUTH_URL, `https://${domain}`);
	assert.equal(services.auth.environment.ALLAUTH_AUTH_SECRET, secret);
	assert.equal(services.auth.environment.BETTER_AUTH_SECRET, undefined);
	assert.equal(services.auth.environment.BETTER_AUTH_URL, undefined);
	assert.equal(services.auth.environment.RP_ID, domain);
	assert.equal(services.auth.environment.TRUSTED_ORIGINS, `https://${domain}`);
	assert.equal(services.proxy.environment.ALLAUTH_DOMAIN, domain);
	assert.equal(
		services.auth.environment.ALLAUTH_DEPLOYMENT_MODE,
		"self-hosted",
	);
});

test("an existing dotenv preserves the original key and explicit or domain-derived origin", (t) => {
	for (const url of [undefined, "https://existing.fixture.example"]) {
		const config = render(
			t,
			existing + (url ? `\nBETTER_AUTH_URL=${url}` : ""),
		);
		assert.equal(config.status, 0, config.stderr);
		const env = JSON.parse(config.stdout).services.auth.environment;
		assert.equal(env.ALLAUTH_AUTH_SECRET, secret);
		assert.equal(env.ALLAUTH_AUTH_URL, url ?? `https://${domain}`);
		assert.equal(env.BETTER_AUTH_SECRET, secret);
	}
});

test("the auth container rejects a missing signing key before migrating or serving", (t) => {
	const result = render(
		t,
		`ALLAUTH_DOMAIN=${domain}\nPOSTGRES_PASSWORD=local-database-fixture`,
	);
	assert.equal(result.status, 0, result.stderr);
	const auth = JSON.parse(result.stdout).services.auth;
	assert.equal(auth.environment.ALLAUTH_AUTH_SECRET, "");
	// Compose config can re-escape dollars for round trips. Docker runs the literal shell command.
	const [shell, flags, script] = auth.command;
	assert.equal(shell, "sh");
	const start = spawnSync("/bin/sh", [flags, script.replaceAll("$$", "$")], {
		env: { ALLAUTH_AUTH_SECRET: "", PATH: "/nonexistent" },
		encoding: "utf8",
	});
	assert.notEqual(start.status, 0);
	assert.match(start.stderr, /Set ALLAUTH_AUTH_SECRET/);
	assert.doesNotMatch(start.stderr, /node:.*not found/);
});
