import { createHash, createHmac } from "node:crypto";
import { isIP } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	newWebhookSigningSecret,
	webhookSignature,
} from "../lib/control/webhook-contract";
import { publicWebhookEnvelope } from "../lib/control/webhook-delivery";
import {
	projectProxySecret,
	verifiedProjectRequest,
} from "../lib/projects/proxy";
import type { Project } from "../lib/projects/registry";
import { handleServiceDirectoryRequest } from "../lib/projects/service-directory-transport";
import { handleProjectAuthentication } from "../lib/projects/session-introspection";
import { isProxyIP, responseCookies } from "../sdk/proxy-transport";
import type { AllAuthServerOptions } from "./index";
import {
	createAllAuthProxy,
	createAllAuthServer,
	isAllAuthServerError,
	verifyWebhook,
} from "./index";

const origin = "https://app.example.test";
const project = {
	id: "00000000-0000-4000-8000-000000000001",
	slug: "fixture-development",
	proxyVersion: "fixture",
	origins: [origin, "http://localhost:3000"],
} as Project;
const backendKey = (byte: string) => `aabk_${project.id}_${byte.repeat(43)}`;
const environment = {
	ALLAUTH_AUTH_SECRET: "root-test-session-secret-for-fixtures",
};
const sessionSecret = "isolated-fixture-session-secret";
const options = {
	project: project.slug,
	appOrigin: origin,
	proxySecret: projectProxySecret(project, environment),
	directoryKey: backendKey("a"),
	organizationsKey: backendKey("b"),
};
const prefix = `allauth_project_${project.slug}.`;
const cookie = encodeURIComponent(
	"fixture." +
		createHmac("sha256", sessionSecret).update("fixture").digest("base64"),
);
function request() {
	return new Request(origin + "/private?user=ignored", {
		headers: {
			cookie: `unrelated=private; ${prefix}session_token=${cookie}; ${prefix}dont_remember=1; allauth_project_other.session_token=no`,
			authorization: "Bearer unrelated",
			"allauth-backend-key": "untrusted",
			"x-real-ip": "203.0.113.2",
			"allauth-proxy-origin": "https://untrusted.example",
		},
	});
}
const session = {
	user: {
		id: "u1",
		name: "Fixture",
		email: "fixture@example.test",
		emailVerified: true,
		publicMetadata: { language: "en" },
		privateMetadata: { internal: "hidden" },
	},
	session: {
		id: "s1",
		userId: "u1",
		token: "hidden",
		createdAt: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 60_000).toISOString(),
	},
};
function server(transport: NonNullable<AllAuthServerOptions["fetch"]>) {
	return createAllAuthServer({ ...options, fetch: transport });
}

/** @see docs/content/docs/integrations/allauth-signed-session-introspection.mdx */
describe("server-side session and permission guards", () => {
	it("passes the native signed admission path, sends only project cookies and never caches a session", async () => {
		const observed: Request[] = [];
		const sessionRead = vi.fn(async (_headers: Headers, verified: Request) => {
			observed.push(verified);
			return Response.json(observed.length === 1 ? session : null);
		});
		const consume = vi.fn(async () => ({ allowed: true, retryAfter: 0 }));
		const fallback = vi.fn(async () => Response.json(null));
		const api = server((url, init) =>
			handleProjectAuthentication(
				new Request(url, init),
				project,
				environment,
				sessionSecret,
				{ session: sessionRead, consume, fallback },
			),
		);
		const viewer = await api.requireSession(request());
		expect(viewer.user.publicMetadata).toEqual({ language: "en" });
		expect(viewer.user).not.toHaveProperty("privateMetadata");
		expect(viewer.session).not.toHaveProperty("token");
		expect(await api.getSession(request())).toBeNull();
		await expect(api.requireSession(request())).rejects.toMatchObject({
			status: 401,
			code: "SESSION_REQUIRED",
		});
		expect(sessionRead).toHaveBeenCalledTimes(3);
		expect(consume).toHaveBeenCalledTimes(3);
		expect(fallback).not.toHaveBeenCalled();
		const upstream = observed[0]!;
		expect(upstream.url).toBe(
			`https://allauth.co/api/projects/${project.slug}/auth/get-session?disableRefresh=true`,
		);
		expect(upstream.headers.get("origin")).toBe(origin);
		expect(upstream.headers.get("cookie")).toBe(
			`${prefix}session_token=${cookie}; ${prefix}dont_remember=1`,
		);
		for (const header of [
			"authorization",
			"allauth-backend-key",
			"x-real-ip",
		]) {
			expect(upstream.headers.has(header)).toBe(false);
		}
		expect(upstream.cache).toBe("no-store");
		expect(upstream.redirect).toBe("error");
	});

	it("isolates refresh and deletion headers and restores HTTP loopback cookie names", async () => {
		const appOrigin = "http://localhost:3000";
		const sent: Request[] = [];
		const api = createAllAuthServer({
			...options,
			appOrigin,
			fetch: async (url, init) => {
				sent.push(
					await verifiedProjectRequest(
						new Request(url, init),
						project,
						environment,
					),
				);
				const headers = new Headers();
				headers.append(
					"set-cookie",
					`__Secure-${prefix}session_token=renewed; Domain=allauth.co; Path=/api; Secure; HttpOnly`,
				);
				headers.append(
					"set-cookie",
					`__Secure-${prefix}dont_remember=; Secure; HttpOnly; Max-Age=0`,
				);
				headers.append(
					"set-cookie",
					"allauth_project_other.session_token=unrelated",
				);
				return Response.json(session, { headers });
			},
		});
		const responseHeaders = new Headers();
		await api.getSession(
			new Request(appOrigin, { headers: request().headers }),
			{ responseHeaders },
		);
		expect(sent[0]?.headers.get("cookie")).toContain(
			`__Secure-${prefix}session_token=`,
		);
		expect(sent[0]?.url.endsWith("/get-session")).toBe(true);
		expect(responseHeaders.getSetCookie()).toEqual([
			`${prefix}session_token=renewed; HttpOnly; Path=/`,
			`${prefix}dont_remember=; HttpOnly; Max-Age=0; Path=/`,
		]);
	});

	it("keeps expired sessions, pending tasks, guests, support and unverified identities distinct", async () => {
		const principal = (user: object, fields: object) =>
			server(async () =>
				Response.json({
					user: { ...session.user, ...user },
					session: { ...session.session, ...fields },
				}),
			);
		expect(
			await principal({}, { expiresAt: new Date(0).toISOString() }).getSession(
				request(),
			),
		).toBeNull();
		await expect(
			principal({}, { status: "pending" }).getSession(request()),
		).rejects.toMatchObject({ status: 403 });
		await expect(
			principal({ isAnonymous: true }, {}).requireSession(request()),
		).rejects.toMatchObject({ status: 403 });
		await expect(
			principal({}, { impersonatedBy: "operator" }).requireSession(request()),
		).rejects.toMatchObject({ status: 403 });
		await expect(
			principal({ emailVerified: false }, {}).requireSession(request(), {
				requireVerifiedEmail: true,
			}),
		).rejects.toMatchObject({ status: 403 });
		const guest = await principal({ isAnonymous: true }, {}).requireSession(
			request(),
			{ allowAnonymous: true },
		);
		expect(guest.user.isAnonymous).toBe(true);
		const support = await principal(
			{},
			{ impersonatedBy: "operator" },
		).requireSession(request(), { allowImpersonation: true });
		expect(support.session.impersonatedBy).toBe("operator");
	});

	it("checks one explicit organization with the live, signed POST body", async () => {
		const seen: Request[] = [];
		const api = server(async (url, init) => {
			seen.push(
				await verifiedProjectRequest(
					new Request(url, init),
					project,
					environment,
				),
			);
			return Response.json({ success: seen.length === 1, error: null });
		});
		const input = {
			organizationId: "org-1",
			permissions: { member: ["create"] },
		};
		expect(await api.hasPermission(request(), input)).toBe(true);
		await expect(api.requirePermission(request(), input)).rejects.toMatchObject(
			{ status: 403, code: "PERMISSION_REQUIRED" },
		);
		await expect(
			api.hasPermission(request(), { ...input, organizationId: "" }),
		).rejects.toThrow(TypeError);
		await expect(
			api.hasPermission(request(), { ...input, permissions: {} }),
		).rejects.toThrow(TypeError);
		expect(seen).toHaveLength(2);
		expect(seen[0]!.method).toBe("POST");
		expect(seen[0]!.url.endsWith("/auth/organization/has-permission")).toBe(
			true,
		);
		expect(await seen[0]!.json()).toEqual(input);
	});

	it("propagates 429 and 503, keeping Retry-After and discarding raw upstream errors", async () => {
		const limited = server(async () =>
			Response.json(
				{ code: "ALLAUTH_SESSION_CHECK_RATE_LIMITED", message: "sensitive" },
				{ status: 429, headers: { "retry-after": "3" } },
			),
		);
		const error: unknown = await limited
			.getSession(request())
			.catch((cause: unknown) => cause);
		expect(isAllAuthServerError(error)).toBe(true);
		expect(error).toMatchObject({
			status: 429,
			code: "ALLAUTH_SESSION_CHECK_RATE_LIMITED",
			retryAfter: "3",
		});
		expect(String(error)).not.toContain("sensitive");
		const unavailable = server(
			async () => new Response("sensitive", { status: 503 }),
		);
		await expect(unavailable.requireSession(request())).rejects.toMatchObject({
			status: 503,
		});
		const disconnected = server(async () => {
			throw new Error(options.proxySecret);
		});
		await expect(disconnected.getSession(request())).rejects.toMatchObject({
			status: 503,
			code: "ALLAUTH_UNAVAILABLE",
		});
	});

	it("rejects malformed successes and invalid project configuration", async () => {
		for (const body of [
			false,
			{
				user: session.user,
				session: { ...session.session, userId: "unrelated" },
			},
			{ user: {} },
		]) {
			await expect(
				server(async () => Response.json(body)).getSession(request()),
			).rejects.toMatchObject({ status: 502 });
		}
		for (const allauthURL of [
			"http://remote.example",
			"https://remote.example/path",
			"https://user@remote.example",
			"https://*.example.test",
		]) {
			expect(() => createAllAuthServer({ ...options, allauthURL })).toThrow(
				TypeError,
			);
		}
		expect(() =>
			createAllAuthServer({ ...options, project: "../root" }),
		).toThrow(TypeError);
		expect(() =>
			createAllAuthServer({ ...options, project: "platform" }),
		).toThrow(TypeError);
		expect(() =>
			createAllAuthServer({
				...options,
				organizationsKey: options.directoryKey,
			}),
		).toThrow(TypeError);
		await expect(
			createAllAuthServer({ project: project.slug }).requireSession(request()),
		).rejects.toThrow(TypeError);
	});
});

describe("framework-independent signed proxy", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("uses a vanilla Fetch request, preserves the signed query and body, and filters credentials", async () => {
		const requests: Request[] = [];
		vi.stubGlobal("fetch", async (url: URL, init: RequestInit) => {
			requests.push(
				await verifiedProjectRequest(
					new Request(url, init),
					project,
					environment,
				),
			);
			return Response.json(
				{ session: { id: "s1", token: "sensitive" } },
				{
					headers: {
						"set-cookie": `__Secure-${prefix}session_token=refresh; Domain=allauth.co; HttpOnly; Secure`,
					},
				},
			);
		});
		const proxy = createAllAuthProxy({
			...options,
			getClientIP: () => "2001:db8::4",
		});
		const body = JSON.stringify({ email: "abc@example.test" });
		const response = await proxy(
			new Request(origin + "/api/allauth/sign-in/email?name=R%C3%A9my", {
				method: "POST",
				headers: { origin, "content-type": "application/json" },
				body,
			}),
		);
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ session: { id: "s1" } });
		expect(response.headers.getSetCookie()).toEqual([
			`__Secure-${prefix}session_token=refresh; HttpOnly; Secure; Path=/`,
		]);
		const signed = requests[0]!;
		expect(signed.url).toEqual(
			`https://allauth.co/api/projects/${project.slug}/auth/sign-in/email?name=R%C3%A9my`,
		);
		expect(signed.headers.get("x-real-ip")).toBe("2001:db8::4");
		expect(signed.headers.has("allauth-backend-key")).toBe(false);
		expect(await signed.text()).toBe(body);
	});

	it("rejects wrong origins, adjacent paths, cross-site writes and server-only endpoints before transport", async () => {
		const transport = vi.fn(async () => Response.json(null));
		vi.stubGlobal("fetch", transport);
		const proxy = createAllAuthProxy({ ...options, basePath: "/auth/local/" });
		for (const url of [
			"https://other.example.test/auth/local/get-session",
			origin + "/auth/localx/get-session",
			origin + "/auth/local/managed-organizations",
			origin + "/auth/local/service-directory/users",
			origin + "/auth/local/sign-in%2Femail",
		])
			expect((await proxy(new Request(url))).status).toBe(404);
		const denial = await proxy(
			new Request(origin + "/auth/local/sign-in/email", {
				method: "POST",
				headers: { origin: "https://other.example.test" },
			}),
		);
		expect(denial.status).toBe(403);
		expect(transport).not.toHaveBeenCalled();
		expect(
			(await proxy(new Request(origin + "/auth/local/get-session"))).status,
		).toBe(200);
		expect(transport).toHaveBeenCalledTimes(1);
	});

	it("matches the platform's IP admission checks on IPv4, IPv6, scopes and malformed literals", () => {
		for (const address of [
			"127.0.0.1",
			"192.0.2.10",
			"255.255.255.255",
			"0.0.0.0",
			"123.456.7.8",
			"001.2.3.4",
			"0x7f.0.0.1",
			"192.0.2.1:80",
			"192.0.2.1, 203.0.113.2",
			"::",
			"::1",
			"::ffff:192.0.2.1",
			"fe80::1%eth0",
			"fe80::1%eth_0",
			"fe80::1%",
			"fe80::1%eth.2",
			"1:2:3:4:5:6:7:8",
			"2001:DB8::1",
			"2001:DB8::192.0.2.3",
			"::ffff:192.0.2.01",
			"fe80::1%a%b",
			"1::2::3",
			"fe80::1 ",
			"[::1]",
			"1:2",
			"127.1",
			"example.com",
			"",
		])
			expect(isProxyIP(address), address).toBe(Boolean(isIP(address)));
	});

	it("reads repeated Worker cookie fields without splitting comma-delimited expiration dates", () => {
		const cookies = ["a=x; Expires=Tue, 15 Jan 2030 10:00:00 GMT", "b=y"];
		const headers = new Headers({ "set-cookie": cookies.join(", ") });
		Object.defineProperties(headers, {
			getSetCookie: { value: undefined },
			getAll: {
				value: (name: string) => (name === "Set-Cookie" ? cookies : []),
			},
		});
		expect(responseCookies(headers)).toEqual(cookies);
	});
});

/** @see docs/content/docs/integrations/allauth-service-directory.mdx */
describe("directory reads", () => {
	it("uses the native backend admission path for all four collections and preserves pagination", async () => {
		const verified: Headers[] = [];
		const paths: string[] = [];
		const queries: unknown[] = [];
		const api = server(async (url, init) => {
			const incoming = new Request(url, init);
			paths.push(new URL(url).pathname.split("/").at(-1)!);
			verified.push(incoming.headers);
			return (
				(await handleServiceDirectoryRequest(incoming, project, {
					authorize: async () => {},
					consume: async () => ({ allowed: true, retryAfter: 0 }),
					read: async (_operation, _headers, query) => {
						queries.push(query);
						return Response.json({
							project: project.slug,
							projectId: project.id,
							environment: "development",
							total: 0,
							limit: Number(query.limit),
							offset: Number(query.offset),
							[paths.at(-1)!]: [],
						});
					},
				})) ?? new Response(null, { status: 401 })
			);
		});
		await api.directory.users({ userId: "user&limit=9" });
		await api.directory.organizations();
		await api.directory.members({
			userId: "u",
			organizationId: "org",
			offset: 100,
			limit: 50,
		});
		await api.directory.roles({ organizationId: "org" });
		expect(paths).toEqual(["users", "organizations", "members", "roles"]);
		expect(queries).toEqual([
			{ userId: "user&limit=9", limit: "25", offset: "0" },
			{ limit: "25", offset: "0" },
			{ userId: "u", organizationId: "org", limit: "50", offset: "100" },
			{ organizationId: "org", limit: "25", offset: "0" },
		]);
		for (const headers of verified) {
			expect([...headers.keys()].sort()).toEqual([
				"accept",
				"allauth-backend-key",
			]);
			expect(headers.get("allauth-backend-key")).toBe(options.directoryKey);
		}
	});

	it("rejects cross-project data, incomplete pages, mismatched users and invalid bounds", async () => {
		const page = {
			project: project.slug,
			projectId: project.id,
			environment: "development",
			total: 1,
			limit: 25,
			offset: 0,
			members: [
				{
					id: "member",
					organizationId: "org",
					userId: "u",
					role: "admin",
					createdAt: session.session.createdAt,
				},
			],
		};
		const read = (overrides: object) =>
			server(async () =>
				Response.json({ ...page, ...overrides }),
			).directory.members({ userId: "u" });
		expect((await read({})).members[0]?.role).toBe("admin");
		for (const override of [
			{ project: "other" },
			{ members: [] },
			{ members: [{ ...page.members[0], userId: "unknown" }] },
		]) {
			await expect(read(override)).rejects.toMatchObject({ status: 502 });
		}
		const transport = vi.fn(async () => Response.json(null));
		await expect(
			server(transport).directory.users({ offset: -1 }),
		).rejects.toThrow(RangeError);
		await expect(
			server(transport).directory.users({ limit: 101 }),
		).rejects.toThrow(RangeError);
		expect(transport).not.toHaveBeenCalled();
	});
});

/** @see docs/content/docs/integrations/allauth-managed-organizations.mdx */
describe("managed organization authority", () => {
	it("sends each typed action with only its dedicated key and keeps operator override separate", async () => {
		const organization = {
			id: "org",
			name: "Org",
			slug: "org",
			externalId: "product:1",
			logo: null,
			joinPolicy: "restricted" as const,
		};
		const actor = { organizationId: "org", actorId: "actor" };
		const invitation = {
			id: "invite",
			organizationId: "org",
			email: "user@example.test",
			role: "member",
			status: "pending",
			expiresAt: session.session.expiresAt,
		};
		const member = {
			id: "m",
			organizationId: "org",
			userId: "u",
			role: "member",
			createdAt: session.session.createdAt,
		};
		const bodies: Record<string, unknown>[] = [];
		const seen: Request[] = [];
		const api = server(async (url, init) => {
			const incoming = new Request(url, init);
			seen.push(incoming);
			const body: Record<string, unknown> = await incoming.json();
			bodies.push(body);
			switch (body.action) {
				case "get":
				case "create":
				case "update":
					return Response.json({ organization });
				case "invite":
				case "revoke-invite":
					return Response.json({ invitation });
				case "list-invitations":
					return Response.json({
						invitations: [invitation],
						limit: 25,
						offset: 0,
						total: 1,
					});
				default:
					return Response.json({ member });
			}
		}).managedOrganizations;
		const creation = { ...organization, ownerId: "u", action: "remove-member" };
		expect(await api.create(creation)).toEqual(organization);
		await api.get(organization.id);
		await api.update({ organizationId: "org", name: "Org" });
		await api.listInvitations(actor);
		const input = {
			...actor,
			role: "member" as const,
			email: invitation.email,
			operator: true,
			action: "transfer-owner",
		};
		await api.invite(input);
		await api.revokeInvite({ ...actor, invitationId: invitation.id });
		const target = { ...actor, memberId: member.id };
		await api.setMemberRole({ ...target, role: "member" });
		await api.removeMember(target);
		await api.transferOwner(target, { operator: true });
		expect(bodies.map((body) => body.action)).toEqual([
			"create",
			"get",
			"update",
			"list-invitations",
			"invite",
			"revoke-invite",
			"set-member-role",
			"remove-member",
			"transfer-owner",
		]);
		expect(bodies[4]).not.toHaveProperty("operator");
		expect(bodies[8]).toMatchObject({
			operator: true,
			actorId: actor.actorId,
			memberId: member.id,
		});
		for (const req of seen) {
			expect(req.method).toBe("POST");
			expect(req.url.endsWith("/auth/managed-organizations")).toBe(true);
			expect(req.headers.get("allauth-backend-key")).toBe(
				options.organizationsKey,
			);
			expect([...req.headers.keys()].sort()).toEqual([
				"accept",
				"allauth-backend-key",
				"content-type",
			]);
		}
	});

	it("does not retry an ambiguous write or silently fall back to the directory credential", async () => {
		const transport = vi.fn(async () => {
			throw new Error("timed out");
		});
		const revoke = {
			actorId: "u",
			organizationId: "org",
			invitationId: "invite",
		};
		await expect(
			server(transport).managedOrganizations.revokeInvite(revoke),
		).rejects.toMatchObject({ status: 503 });
		expect(transport).toHaveBeenCalledTimes(1);
		const readOnly = createAllAuthServer({
			project: project.slug,
			directoryKey: options.directoryKey,
			fetch: transport,
		});
		await expect(
			readOnly.managedOrganizations.revokeInvite(revoke),
		).rejects.toThrow(TypeError);
		expect(transport).toHaveBeenCalledTimes(1);
	});
});

describe("AllAuth identity webhooks", () => {
	const secret = newWebhookSigningSecret();
	const envelope = publicWebhookEnvelope({
		data: {
			event: {
				id: "event-1",
				type: "user.created",
				createdAt: new Date().toISOString(),
				metadata: {},
			},
			user: {
				id: "u1",
				name: "Piñata",
				email: "user@example.test",
				emailVerified: true,
			},
		},
	});
	const payload = JSON.stringify(envelope);
	async function delivery(delta = 0, changedBody = payload) {
		const id = "delivery-1";
		const timestamp = String(Math.floor(Date.now() / 1000) + delta);
		const signature = await webhookSignature(secret, id, timestamp, payload);
		return new Request(origin, {
			method: "POST",
			body: changedBody,
			headers: {
				"webhook-id": id,
				"webhook-timestamp": timestamp,
				"webhook-signature": "v2,unknown " + signature,
			},
		});
	}

	it("verifies an actual platform signature over the raw UTF-8 bytes and preserves the delivery ID", async () => {
		expect(await verifyWebhook(await delivery(), secret)).toEqual({
			...envelope,
			deliveryId: "delivery-1",
		});
	});

	it("rejects stale, future, tampered, repeated-body and wrong-key requests", async () => {
		const swapped = await delivery();
		swapped.headers.set("webhook-id", "delivery-2");
		const consumed = await delivery();
		await consumed.text();
		for (const req of [
			await delivery(-301),
			await delivery(302),
			await delivery(0, payload + " "),
			swapped,
			consumed,
		]) {
			await expect(verifyWebhook(req, secret)).rejects.toMatchObject({
				status: 400,
				code: "INVALID_WEBHOOK",
			});
		}
		await expect(
			verifyWebhook(await delivery(), newWebhookSigningSecret()),
		).rejects.toMatchObject({ code: "INVALID_WEBHOOK" });
	});
});

// cspell:words aamk aamt aaok
describe("machine credentials", () => {
	const machineKey = "aamk_" + "g".repeat(43);
	const token = "aamt_" + "t".repeat(43);
	const key = "aaok_" + "k".repeat(43);
	const access = { audience: project.id, scopes: ["reports:read"] };
	const id = "c0000000-0000-4000-8000-000000000003";
	const machineId = "e0000000-0000-4000-8000-000000000002";
	const grant = { ...access, id, expiresAt: "2099-01-02T00:00:00Z" };
	const organizationId = "alpha";
	const issued = { ...grant, machineId, token };
	const identity = { ...grant, machineId, kind: "machine" };
	const organization = { ...grant, organizationId, kind: "organization" };
	it("sends only the machine credential and the required bearer to the service", async () => {
		const results = [
			issued,
			{ ...identity, extra: "omit" },
			organization,
			{ revoked: true },
		];
		const calls: unknown[] = [];
		const { machines } = createAllAuthServer({
			...options,
			machineKey,
			fetch: async (url, init) => {
				expect(url).toBe(
					"https://allauth.co/api/projects/" + project.slug + "/machines",
				);
				expect(init).toMatchObject({
					method: "POST",
					redirect: "error",
					credentials: "omit",
					cache: "no-store",
				});
				const headers = new Headers(init.headers);
				expect(headers.get("allauth-machine-key")).toBe(machineKey);
				expect(
					[...headers.keys()].every((name) =>
						[
							"accept",
							"content-type",
							"allauth-machine-key",
							"authorization",
						].includes(name),
					),
				).toBe(true);
				calls.push([
					headers.get("authorization"),
					JSON.parse(String(init.body)),
				]);
				return Response.json(results.shift());
			},
		});
		expect(await machines.issue({ ...access, expiresInSeconds: 60 })).toEqual(
			issued,
		);
		expect(await machines.verify({ ...access, token })).toEqual(identity);
		expect(
			await machines.verifyOrganizationKey({ ...access, key, organizationId }),
		).toEqual(organization);
		expect(await machines.revoke({ id })).toEqual({ revoked: true });
		expect(calls).toEqual([
			[null, { action: "issue", ...access, expiresInSeconds: 60 }],
			["Bearer " + token, { action: "verify", scopes: access.scopes }],
			[
				"Bearer " + key,
				{
					action: "verifyOrganizationKey",
					scopes: access.scopes,
					organizationId,
				},
			],
			[null, { action: "revoke", id }],
		]);
	});
	it("does not use other credentials, accept empty checks or mix token types", async () => {
		const fetch = vi.fn();
		const { machines } = createAllAuthServer({ ...options, machineKey, fetch });
		await expect(
			createAllAuthServer({ ...options, fetch }).machines.issue(access),
		).rejects.toThrow(TypeError);
		await expect(
			machines.issue({ ...access, expiresInSeconds: 3601 }),
		).rejects.toThrow(TypeError);
		await expect(machines.verify({ ...access, token: key })).rejects.toThrow(
			TypeError,
		);
		await expect(
			machines.verifyOrganizationKey({ ...access, key: token, organizationId }),
		).rejects.toThrow(TypeError);
		await expect(
			machines.verify({ ...access, token, scopes: [] }),
		).rejects.toThrow(TypeError);
		expect(fetch).not.toHaveBeenCalled();
	});
	it.each([
		{ audience: id },
		{ scopes: ["reports:write"] },
		{ expiresAt: "1970-01-01" },
		{ expiresAt: "invalid" },
		{ kind: "organization" },
		{ machineId: "" },
	])("rejects invalid authorization results %j", async (delta) => {
		const { machines } = createAllAuthServer({
			...options,
			machineKey,
			fetch: async () => Response.json({ ...identity, ...delta }),
		});
		await expect(machines.verify({ ...access, token })).rejects.toMatchObject({
			code: "INVALID_ALLAUTH_RESPONSE",
		});
	});
	it("binds the organization and checks for extra scopes on issue", async () => {
		const { machines } = createAllAuthServer({
			...options,
			machineKey,
			fetch: async () =>
				Response.json({
					...organization,
					...issued,
					scopes: [...access.scopes, "reports:write"],
				}),
		});
		await expect(
			machines.verifyOrganizationKey({
				...access,
				key,
				organizationId: "beta",
			}),
		).rejects.toMatchObject({ code: "INVALID_ALLAUTH_RESPONSE" });
		await expect(machines.issue(access)).rejects.toMatchObject({
			code: "INVALID_ALLAUTH_RESPONSE",
		});
	});
});

// cspell:words aatu
describe("signed customer billing", () => {
	const billingKey = "aatu_" + "x".repeat(43);
	const subject = { organizationId: "org" };
	it("signs the exact resource and body without proxy, browser or directory credentials", async () => {
		const calls: unknown[] = [];
		const { billing } = createAllAuthServer({
			...options,
			billingKey,
			fetch: async (url, init) => {
				const target = new URL(url);
				expect(target.href).toBe(
					"https://allauth.co/api/projects/" +
						project.slug +
						"/tenant-billing/usage",
				);
				const body = String(init.body);
				const headers = new Headers(init.headers);
				const timestamp = headers.get("x-allauth-usage-timestamp");
				expect(timestamp).toMatch(/^\d{10}$/);
				expect([...headers.keys()].sort()).toEqual([
					"accept",
					"content-type",
					"x-allauth-usage-signature",
					"x-allauth-usage-timestamp",
				]);
				expect(headers.get("x-allauth-usage-signature")).toBe(
					createHmac("sha256", billingKey)
						.update(
							[
								timestamp,
								"POST",
								target.pathname,
								createHash("sha256").update(body).digest("hex"),
							].join("\n"),
						)
						.digest("hex"),
				);
				const fields = JSON.parse(body);
				calls.push(fields);
				return Response.json(
					fields.action === "guard"
						? { allowed: false }
						: fields.action === "check"
							? { allowed: true }
							: { queued: true },
				);
			},
		});
		const requirements = {
			plan: "team",
			minimumSeats: 4,
			entitlement: "reports",
		};
		const event = { feature: "exports", value: 5, idempotencyKey: "event1" };
		expect(await billing.guard(subject, requirements)).toBe(false);
		expect(await billing.check(subject, "reports")).toBe(true);
		expect(await billing.usage(subject, event)).toEqual({ queued: true });
		expect(
			await billing.seats(subject, {
				...event,
				value: 0,
				idempotencyKey: "event2",
			}),
		).toEqual({ queued: true });
		expect(calls).toEqual([
			{ action: "guard", subject, ...requirements },
			{ action: "check", subject, feature: "reports" },
			{ action: "usage", subject, ...event },
			{
				action: "seats",
				subject,
				...event,
				value: 0,
				idempotencyKey: "event2",
			},
		]);
	});
	it("refuses ambiguous subjects, bad requirements and malformed approvals", async () => {
		const fetch = vi.fn(async () => Response.json({ allowed: "true" }));
		const { billing } = createAllAuthServer({ ...options, billingKey, fetch });
		await expect(billing.guard(subject, { minimumSeats: 0 })).rejects.toThrow(
			TypeError,
		);
		await expect(
			billing.guard(
				{ ...subject, userId: "mixed" } as unknown as typeof subject,
				{ plan: "team" },
			),
		).rejects.toThrow(TypeError);
		await expect(
			billing.usage(subject, {
				feature: "exports",
				value: 0,
				idempotencyKey: "none",
			}),
		).rejects.toThrow(TypeError);
		await expect(
			createAllAuthServer({ ...options, fetch }).billing.guard(subject, {
				plan: "team",
			}),
		).rejects.toThrow(TypeError);
		expect(fetch).not.toHaveBeenCalled();
		await expect(
			billing.guard(subject, { plan: "team" }),
		).rejects.toMatchObject({ code: "INVALID_ALLAUTH_RESPONSE" });
	});
});
