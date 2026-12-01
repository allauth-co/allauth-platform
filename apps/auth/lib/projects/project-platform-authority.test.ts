import { createHmac } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { defaultAuthPolicy } from "../auth-policy/policy";
import { createProjectPlatformAuthority } from "./project-platform-authority";
import type { Project } from "./registry";

const { query, openLegacy, verifyBrokerFactor } = vi.hoisted(() => ({
	query: vi.fn(),
	openLegacy: vi.fn(),
	verifyBrokerFactor: vi.fn(),
}));

vi.mock("./registry", () => ({
	projectRegistryPool: () => ({ query }),
}));

vi.mock("./legacy-project-platform-authority", () => {
	openLegacy();
	return { legacyProjectPlatformAuthority: { verifyBrokerFactor } };
});

const secret = "disposable-platform-project-authority-fixture";
const env = {
	ALLAUTH_AUTH_URL: "https://root.example",
	ALLAUTH_AUTH_SECRET: secret,
};
const sessionName = "__Secure-better-auth.session_token";
const token = "storage-fixture-token";

function cookie(key = secret, name = sessionName) {
	const signature = createHmac("sha256", key).update(token).digest("base64");
	return `${name}=${encodeURIComponent(`${token}.${signature}`)}`;
}

const row = {
	sessionId: "root-session",
	userId: "root-user",
	name: "Root owner",
	email: "owner@example.test",
	emailVerified: true,
	role: "admin",
	banned: null,
	impersonatedBy: null,
};

beforeEach(() => {
	query.mockReset();
	verifyBrokerFactor.mockReset();
});

describe("project console platform authority", () => {
	it("reads the root session without loading the legacy engine and returns only principal fields", async () => {
		query.mockResolvedValue({
			rows: [
				{ ...row, token, twoFactorEnabled: true, directoryDisabled: false },
			],
		});
		const authority = createProjectPlatformAuthority(env);
		await expect(
			authority.readPrincipal(new Headers({ cookie: cookie() })),
		).resolves.toEqual({
			session: {
				id: row.sessionId,
				userId: row.userId,
				impersonatedBy: undefined,
			},
			user: {
				id: row.userId,
				name: row.name,
				email: row.email,
				emailVerified: true,
				role: "admin",
				banned: undefined,
			},
		});
		expect(query).toHaveBeenCalledWith(
			expect.stringContaining('FROM public."session"'),
			[token],
		);
		expect(openLegacy).not.toHaveBeenCalled();
	});

	it.each([
		{ emailVerified: true, twoFactorEnabled: false },
		{ emailVerified: false, twoFactorEnabled: true },
	])("rechecks current platform policy for a previously issued session with %o", async (enrollment) => {
		const authority = createProjectPlatformAuthority(env);
		const headers = new Headers({ cookie: cookie() });
		const account = { rows: [{ ...row, ...enrollment }] };
		query.mockResolvedValueOnce(account).mockResolvedValueOnce({ rows: [] });
		await expect(authority.readPrincipal(headers)).resolves.toMatchObject({
			session: { id: row.sessionId },
		});
		query.mockReset().mockResolvedValueOnce(account).mockResolvedValueOnce({
			rows: [
				{
					version: 1,
					updatedAt: new Date(),
					policy: {
						...defaultAuthPolicy,
						signUpEnabled: false,
						mfaMode: "required",
					},
				},
			],
		});
		await expect(authority.readPrincipal(headers)).resolves.toBeNull();
		expect(query).toHaveBeenLastCalledWith(
			expect.stringContaining('"allauthAuthConfiguration"'),
			["platform"],
		);
	});

	it("propagates a policy storage failure before admitting an unenrolled session", async () => {
		query
			.mockResolvedValueOnce({ rows: [{ ...row, twoFactorEnabled: false }] })
			.mockRejectedValueOnce(new Error("Policy unavailable"));
		await expect(
			createProjectPlatformAuthority(env).readPrincipal(
				new Headers({ cookie: cookie() }),
			),
		).rejects.toThrow("Policy unavailable");
	});

	it("rejects missing, mismatched, unsigned, and mixed-authority credentials before reading the database", async () => {
		const authority = createProjectPlatformAuthority(env);
		for (const headers of [
			new Headers(),
			new Headers({
				cookie: cookie(secret, "__Secure-allauth_project_alpha.session_token"),
			}),
			new Headers({ cookie: cookie("unrelated-signing-key") }),
			new Headers({
				cookie: cookie(),
				authorization: "Bearer different-session",
			}),
		]) {
			await expect(authority.readPrincipal(headers)).resolves.toBeNull();
		}
		expect(query).not.toHaveBeenCalled();
		expect(openLegacy).not.toHaveBeenCalled();
	});

	it("returns no principal for a revoked or expired record and propagates a database failure", async () => {
		const authority = createProjectPlatformAuthority(env);
		const headers = new Headers({ cookie: cookie() });
		query.mockResolvedValueOnce({ rows: [] });
		await expect(authority.readPrincipal(headers)).resolves.toBeNull();
		query.mockRejectedValueOnce(new Error("Database unavailable"));
		await expect(authority.readPrincipal(headers)).rejects.toThrow(
			"Database unavailable",
		);
		expect(openLegacy).not.toHaveBeenCalled();
	});

	it("delegates only broker factor verification to the compatibility authority", async () => {
		const authority = createProjectPlatformAuthority(env);
		const request = new Request(env.ALLAUTH_AUTH_URL, { method: "POST" });
		const project = { id: "project" } as Project;
		const factor = { code: "123456", method: "totp" } as const;
		const response = Response.json({ success: true });
		verifyBrokerFactor.mockResolvedValue(response);
		await expect(
			authority.verifyBrokerFactor(
				request,
				project,
				env.ALLAUTH_AUTH_URL,
				factor,
			),
		).resolves.toBe(response);
		expect(openLegacy).toHaveBeenCalledOnce();
		expect(verifyBrokerFactor).toHaveBeenCalledWith(
			request,
			project,
			env.ALLAUTH_AUTH_URL,
			factor,
		);
		expect(query).not.toHaveBeenCalled();
	});
});
