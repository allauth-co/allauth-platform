import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createClient } from "./client.js";
import { loadCredentials, removeCredentials, saveCredentials } from "./credentials.js";

const origin = "https://allauth.example";
const cookie = "__Secure-allauth.session_token=existing.signature";
const read = { method: "GET", path: "/api/workspaces" };
const write = { method: "POST", path: "/api/workspaces", body: { name: "Example" } };
const expires = 15 * 60_000;
const renewalPath = "/api/auth/get-session";
const json = (body: unknown, status = 200, headers?: HeadersInit) =>
	new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
let dir: string;
let credentialsFile: string;

beforeEach(async () => {
	dir = await mkdtemp(join(tmpdir(), "allauth-mcp-renew-"));
	credentialsFile = join(dir, "credentials.json");
	vi.stubEnv("ALLAUTH_COOKIE", "");
	vi.stubEnv("ALLAUTH_COOKIE_FILE", "");
	await saveCredentials(origin, cookie, credentialsFile);
});

afterEach(async () => {
	vi.useRealTimers();
	vi.unstubAllEnvs();
	await rm(dir, { recursive: true, force: true });
});

describe("activity-driven session renewal", () => {
	it("keeps a remembered device active across normal expiry using the original cookie and server session", async () => {
		vi.useFakeTimers({ toFake: ["Date"] });
		const start = Date.UTC(2026, 0, 1);
		vi.setSystemTime(start);
		let expiresAt = start + expires;
		const transport = vi.fn<typeof fetch>(async (url, init) => {
			const path = new URL(String(url)).pathname;
			expect(new Headers(init?.headers).get("cookie")).toBe(cookie);
			if (Date.now() >= expiresAt) return json(null, 401);
			if (path === renewalPath) {
				expect(init?.method).toBe("GET");
				expect(init?.redirect).toBe("error");
				if (Date.now() >= expiresAt - expires / 2) expiresAt = Date.now() + expires;
				return json({ user: { id: "one-user" }, session: { token: "private" } }, 200, { "set-cookie": cookie });
			}
			return json({ workspaces: ["one-workspace"] });
		});
		const request = async () => (await createClient({ baseURL: origin, fetch: transport, credentialsFile })).request(read);
		await request();
		vi.setSystemTime(start + 10 * 60_000);
		await request();
		vi.setSystemTime(start + 16 * 60_000);
		await expect(request()).resolves.toEqual({ workspaces: ["one-workspace"] });
		expect(expiresAt).toBeGreaterThan(start + expires);
		expect(await loadCredentials(origin, credentialsFile)).toBe(cookie);
	});

	it("coalesces concurrent clients and skips further checks until more activity is due", async () => {
		const paths: string[] = [];
		const transport = vi.fn<typeof fetch>(async (url) => {
			paths.push(new URL(String(url)).pathname);
			return json({});
		});
		const call = async () => (await createClient({ baseURL: origin, credentialsFile, fetch: transport })).request(read);
		await Promise.all(Array.from({ length: 8 }, call));
		await call();
		expect(paths.filter((p) => p === renewalPath)).toHaveLength(1);
		expect(paths.filter((p) => p === read.path)).toHaveLength(9);
	});

	it.each([401, 403])("keeps management denial (%s) authoritative and skips renewal", async (status) => {
		const transport = vi.fn<typeof fetch>(async () => json({}, status));
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport });
		await expect(client.request(write)).rejects.toThrow(`HTTP ${status}`);
		expect(transport).toHaveBeenCalledTimes(1);
	});

	it("preserves an admitted write across a renewal timeout and never retries the write", async () => {
		const transport = vi.fn<typeof fetch>(async (url, init) => {
			if (new URL(String(url)).pathname !== renewalPath) return json({ id: "workspace" });
			return new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(new Error("timeout"))));
		});
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport, timeoutMs: 5 });
		await expect(client.request(write)).resolves.toEqual({ id: "workspace" });
		expect(transport.mock.calls.map(([url]) => new URL(String(url)).pathname)).toEqual([write.path, renewalPath]);
	});

	it("does not resurrect a session revoked between management admission and the renewal check", async () => {
		const paths: string[] = [];
		let valid = true;
		const transport = vi.fn<typeof fetch>(async (url) => {
			const path = new URL(String(url)).pathname;
			paths.push(path);
			if (path === renewalPath) return json(null, 200, { "set-cookie": "allauth.session_token=; Max-Age=0" });
			if (!valid) return json({}, 401);
			valid = false;
			return json({ successful: true });
		});
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport });
		await expect(client.request(write)).resolves.toEqual({ successful: true });
		await expect(client.request(read)).rejects.toThrow("HTTP 401");
		expect(paths).toEqual([write.path, renewalPath, read.path]);
	});

	it.each(["option", "env", "file"])("leaves externally supplied cookies alone (%s)", async (source) => {
		const cookieFile = join(dir, "external");
		await writeFile(cookieFile, cookie, { mode: 0o600 });
		if (source === "env") vi.stubEnv("ALLAUTH_COOKIE", cookie);
		const transport = vi.fn<typeof fetch>(async () => json({}));
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport,
			...(source === "option" ? { cookie } : source === "file" ? { cookieFile } : {}) });
		await client.request(read);
		expect(transport).toHaveBeenCalledTimes(1);
	});

	it("skips renewal after logout during an admitted request", async () => {
		const transport = vi.fn<typeof fetch>(async () => {
			await removeCredentials(origin, credentialsFile);
			return json({ successful: true });
		});
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport });
		await expect(client.request(write)).resolves.toEqual({ successful: true });
		expect(transport).toHaveBeenCalledTimes(1);
		expect(await loadCredentials(origin, credentialsFile)).toBeUndefined();
	});

	it("ignores rotated cookies and confines each check to the saved origin", async () => {
		const other = "https://separate.example";
		await saveCredentials(other, "other.session_token=other.signature", credentialsFile);
		const stored = await readFile(credentialsFile, "utf8");
		const calls: string[] = [];
		const transport = vi.fn<typeof fetch>(async (url, init) => {
			const target = new URL(String(url));
			expect(new Headers(init?.headers).get("cookie")).toBe(target.origin === origin ? cookie : "other.session_token=other.signature");
			calls.push(target.href);
			return json({}, 200, { "set-cookie": "other.session_token=replacement" });
		});
		for (const baseURL of [origin, other]) {
			await (await createClient({ baseURL, credentialsFile, fetch: transport })).request(read);
		}
		expect(calls).toEqual([origin + read.path, origin + renewalPath, other + read.path, other + renewalPath]);
		expect(await readFile(credentialsFile, "utf8")).toBe(stored);
	});

	it("does not renew on public health checks", async () => {
		const transport = vi.fn<typeof fetch>(async () => json({ status: "ok" }));
		const client = await createClient({ baseURL: origin, credentialsFile, fetch: transport });
		await client.request({ method: "GET", path: "/api/health" });
		expect(transport).toHaveBeenCalledTimes(1);
	});
});
