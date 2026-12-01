import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, expect, it, vi } from "vitest";
import OrganizationSSOPage from "@/app/organizations/[id]/sso/page";
import { HostedProjectAuth } from "@/components/hosted-project-auth";
import type { HostedProjectAuthPageProps } from "@/components/hosted-project-auth-page";
import { HostedProjectAuthPage } from "@/components/hosted-project-auth-page";
import { HostedProjectIssuerNavigation } from "@/components/hosted-project-auth-status";
import { HostedProjectUnavailable } from "@/components/hosted-project-unavailable";
import { SSOManagement } from "@/components/management/sso";
import { PlatformHostedAuth } from "@/components/platform-hosted-auth";
import { PlatformSignIn } from "@/components/platform-sign-in";
import { portalHeader } from "./domains/edge";
import { projectWriterUnavailable } from "./projects/project-engine-unavailable";
import { platformWorkspaceId } from "./workspaces/types";

const runtime = vi.hoisted(() => ({
	headers: vi.fn(),
	getAuthEnvironment: vi.fn(),
	withPortalHeadersEngine: vi.fn(),
	portalSession: vi.fn(),
	readWriter: vi.fn(),
}));
vi.mock("next/headers", () => ({ headers: runtime.headers }));
vi.mock("next/navigation", () => ({
	notFound: () => {
		throw new Error("not found");
	},
	redirect: (path: string) => {
		throw new Error(`redirect:${path}`);
	},
}));
vi.mock("./auth-environment", () => ({
	getAuthEnvironment: runtime.getAuthEnvironment,
}));
vi.mock("./projects/project-engine-writer-lease", () => ({
	createProjectEngineWriterLease: () => ({ read: runtime.readWriter }),
}));
vi.mock("./domains/hosting", () => ({
	withPortalHeadersEngine: runtime.withPortalHeadersEngine,
	portalSession: runtime.portalSession,
}));
vi.mock("@/components/hosted-project-auth", () => ({
	HostedProjectAuth: () => null,
}));
vi.mock("@/components/management/sso", () => ({
	SSOManagement: () => null,
}));

function engineConfiguration(configuration: Record<string, unknown>) {
	return {
		dispatch: vi.fn(async (_request: Request) =>
			Response.json({
				emailPassword: true,
				google: false,
				organizations: true,
				twoFactor: true,
				...configuration,
			}),
		),
		readOAuthContext: vi.fn(
			async (_request: Request): Promise<Response> =>
				new Response(null, { status: 400 }),
		),
	};
}

const accountsHostname = "accounts.fixture.example";
const project = {
	id: "018dad31-1be5-4f84-9196-68949a8db228",
	slug: "fixture-project",
	environment: "development",
};

beforeEach(() => {
	runtime.headers
		.mockReset()
		.mockResolvedValue(new Headers({ host: "accounts.fixture.example" }));
	runtime.getAuthEnvironment
		.mockReset()
		.mockResolvedValue({ ALLAUTH_PROJECT_HOSTED_UI_PROJECT_IDS: project.id });
	runtime.withPortalHeadersEngine.mockReset();
	runtime.portalSession.mockReset();
	runtime.readWriter.mockReset();
});

it("preserves exact sign-out destinations, verifies a direct OAuth query, and defaults to native UI", async () => {
	const read = (searchParams: HostedProjectAuthPageProps["searchParams"]) =>
		HostedProjectAuthPage({ view: "signOut", searchParams });
	const platform = await read(Promise.resolve({}));
	expect(platform.type).toBe(PlatformHostedAuth);
	expect(platform.props).toEqual({ view: "signOut" });
	expect(runtime.withPortalHeadersEngine).not.toHaveBeenCalled();

	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const direct = await read(Promise.resolve({}));
	expect(direct.type).toBe(HostedProjectAuth);
	expect(direct.props).toMatchObject({
		view: "signOut",
		destination: "/sign-in",
	});
	const callback = "/account/security?state=one%2Btwo#sessions";
	const local = await read(Promise.resolve({ callbackUrl: callback }));
	expect(local.props).toMatchObject({
		destination: `/sign-in?${new URLSearchParams({ callbackUrl: callback })}`,
	});
	await expect(
		read(Promise.resolve({ callbackUrl: "//other.example/account" })),
	).rejects.toThrow("redirect:/auth-error");
	const signed = {
		client_id: "fixture",
		resource: ["one", "two"],
		sig: "fixture",
	};
	const query = "client_id=fixture&resource=one&resource=two&sig=fixture";
	engine.readOAuthContext.mockResolvedValueOnce(
		Response.json({ continueURL: `/oauth2/continue?${query}` }),
	);
	const oauth = await read(Promise.resolve(signed));
	expect(oauth.type).toBe(HostedProjectAuth);
	expect(oauth.props).toMatchObject({ destination: `/sign-in?${query}` });
	expect(engine.readOAuthContext.mock.calls[0]?.[0].url).toBe(
		`https://${accountsHostname}/api/oauth/context?${query}`,
	);
	await expect(read(Promise.resolve(signed))).rejects.toThrow(
		"redirect:/auth-error",
	);
});

it("shows supported callback results with verified local destinations and keeps redirect compatibility", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engineConfiguration({ emailPassword: true }), new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const bare = await HostedProjectAuthPage({
		view: "authCallback",
		searchParams: Promise.resolve({}),
	});
	expect(bare.type).toBe(HostedProjectAuth);
	expect(bare.props).toMatchObject({
		view: "authCallback",
		destination: "/sign-in",
	});
	for (const [searchParams, status, destination] of [
		[
			{ result: "email_verified", returnTo: "/account?tab=profile#email" },
			"emailVerified",
			"/account?tab=profile#email",
		],
		[
			{ status: "success", source: "link account" },
			"accountLinked",
			"/account/security",
		],
		[
			{ result: "password_reset", returnTo: "/account" },
			"passwordReset",
			"/sign-in",
		],
		[{ result: "signed-up" }, "signupComplete", "/sign-in"],
	] as const) {
		const result = await HostedProjectAuthPage({
			view: "authCallback",
			searchParams: Promise.resolve(searchParams),
		});
		expect(result.type).toBe(HostedProjectAuth);
		expect(result.props).toMatchObject({ callbackStatus: status, destination });
	}
	for (const [view, query] of [
		[
			"authCallback",
			{ result: "email_verified", returnTo: "//other.example/path" },
		],
		[
			"authCallback",
			{ result: "email_verified", returnTo: "/api/auth/callback" },
		],
		["authCallback", { result: "email_verified", code: "opaque" }],
	] as const) {
		await expect(
			HostedProjectAuthPage({
				view,
				searchParams: Promise.resolve(query),
			}),
		).rejects.toThrow("redirect:/auth-error");
	}
	expect(runtime.portalSession).not.toHaveBeenCalled();
	const redirect = () =>
		HostedProjectAuthPage({
			view: "authRedirect",
			searchParams: Promise.resolve({}),
		});
	runtime.portalSession.mockResolvedValueOnce(null);
	await expect(redirect()).rejects.toThrow("redirect:/sign-in");
	runtime.portalSession.mockResolvedValueOnce({ user: { id: "fixture" } });
	await expect(redirect()).rejects.toThrow("redirect:/");
});

function redirectFixture() {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	return {
		engine,
		read: (params: Awaited<HostedProjectAuthPageProps["searchParams"]>) =>
			HostedProjectAuthPage({
				view: "authRedirect",
				searchParams: Promise.resolve(params),
			}),
	};
}

it("keeps a same-origin redirect intact through hosted sign-in", async () => {
	const { engine, read } = redirectFixture();
	const path = "/account/security?state=one%2Btwo#sessions";
	runtime.portalSession.mockResolvedValueOnce({ user: { id: "fixture" } });
	await expect(
		read({ redirectTo: `https://${accountsHostname}${path}` }),
	).rejects.toThrow(`redirect:${path}`);
	runtime.portalSession.mockResolvedValueOnce(null);
	const signIn = new URLSearchParams({ returnTo: path });
	await expect(read({ redirectTo: path })).rejects.toThrow(
		`redirect:/sign-in?${signIn}`,
	);
	expect(engine.dispatch).not.toHaveBeenCalled();

	const next = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({ returnTo: signIn.get("returnTo")! }),
	});
	expect(next.type).toBe(HostedProjectAuth);
	expect(next.props).toMatchObject({ destination: path });
});

it("hands an existing GET authorization continuation back to the verified hosted issuer", async () => {
	const { engine, read } = redirectFixture();
	const request =
		"/api/auth/oauth2/authorize?client_id=fixture&response_type=code&state=one%2Btwo";
	const navigation = await read({ redirectTo: request });
	expect(navigation.type).toBe(HostedProjectIssuerNavigation);
	expect(navigation.props).toEqual({ destination: request });
	expect(runtime.portalSession).not.toHaveBeenCalled();
	expect(engine.readOAuthContext).not.toHaveBeenCalled();
	expect(engine.dispatch).not.toHaveBeenCalled();
});

it("verifies a signed redirect continuation and carries it through signed-out login", async () => {
	const { engine, read } = redirectFixture();
	const params = {
		client_id: "fixture",
		resource: ["one", "two"],
		sig: "fixture",
	};
	const query = "client_id=fixture&resource=one&resource=two&sig=fixture";
	const path = `/oauth2/continue?${query}`;
	engine.readOAuthContext.mockResolvedValueOnce(
		Response.json({ continueURL: path }),
	);
	runtime.portalSession.mockResolvedValueOnce(null);
	await expect(read({ redirectTo: path })).rejects.toThrow(
		`redirect:/sign-in?${new URLSearchParams({ returnTo: path })}`,
	);
	expect(engine.readOAuthContext.mock.calls[0]?.[0].url).toBe(
		`https://${accountsHostname}/api/oauth/context?${query}`,
	);
	engine.readOAuthContext.mockResolvedValueOnce(
		Response.json({ continueURL: path }),
	);
	runtime.portalSession.mockResolvedValueOnce({ user: { id: "fixture" } });
	await expect(read(params)).rejects.toThrow(`redirect:${path}`);

	runtime.portalSession.mockClear();
	await expect(read({ redirectTo: path })).rejects.toThrow(
		"redirect:/auth-error",
	);
	expect(runtime.portalSession).not.toHaveBeenCalled();
});

it("resolves an old interface link and refuses unsafe or ambiguous auth redirects", async () => {
	const { engine, read } = redirectFixture();
	await expect(
		read({ interface: "legacy", redirectTo: "/account" }),
	).rejects.toThrow("redirect:/sign-in?returnTo=%2Faccount");
	runtime.portalSession.mockClear();
	for (const params of [
		{ interface: "other", redirectTo: "/account" },
		{ interface: ["legacy", "legacy"], redirectTo: "/account" },
		{ redirectTo: ["/account", "/console"] },
		{ redirectTo: "//elsewhere.example/account" },
		{ redirectTo: `https://${accountsHostname}//elsewhere.example/account` },
		{ redirectTo: "https://elsewhere.example/account" },
		{ redirectTo: "/auth-redirect?redirectTo=%2Faccount" },
		{ redirectTo: "/%61uth-redirect?redirectTo=%2Faccount" },
		{ redirectTo: "/api/auth/verify-email?token=opaque" },
		{ redirectTo: "/api/auth/oauth2/authorize?client_id=fixture#unsupported" },
	]) {
		await expect(read(params)).rejects.toThrow("redirect:/auth-error");
	}
	expect(runtime.portalSession).not.toHaveBeenCalled();
	expect(engine.readOAuthContext).not.toHaveBeenCalled();
});

it("uses the standard page for an unverified account hostname without looking up project configuration", async () => {
	const result = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({}),
	});
	expect(result.type).toBe(PlatformSignIn);
	expect(runtime.getAuthEnvironment).not.toHaveBeenCalled();
	expect(runtime.withPortalHeadersEngine).not.toHaveBeenCalled();
});

it("rejects an unsigned project OAuth query without loading a legacy form", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	await expect(
		HostedProjectAuthPage({
			view: "signIn",
			searchParams: Promise.resolve({ client_id: "fixture" }),
		}),
	).rejects.toThrow("redirect:/auth-error");
	expect(runtime.withPortalHeadersEngine).toHaveBeenCalledOnce();
	expect(engine.dispatch).not.toHaveBeenCalled();
});

it("renders verified signed OAuth sign-in and MFA with the exact continuation", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const signed = {
		client_id: "fixture",
		sig: "fixture-signature",
		exp: "1700000000",
	};
	const query = new URLSearchParams(signed).toString();
	const destination = `/oauth2/continue?${query}`;
	engine.readOAuthContext.mockResolvedValue(
		Response.json({ continueURL: destination }),
	);
	const signIn = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve(signed),
	});
	expect(signIn.type).toBe(HostedProjectAuth);
	expect(signIn.props).toMatchObject({ destination });
	expect(engine.readOAuthContext.mock.calls[0]?.[0].url).toBe(
		`https://${accountsHostname}/api/oauth/context?${query}`,
	);

	engine.readOAuthContext.mockResolvedValue(
		Response.json({ continueURL: destination }),
	);
	const factor = await HostedProjectAuthPage({
		view: "twoFactor",
		searchParams: Promise.resolve({ callbackUrl: destination }),
	});
	expect(factor.type).toBe(HostedProjectAuth);
	expect(factor.props).toMatchObject({ destination, view: "twoFactor" });

	engine.readOAuthContext.mockResolvedValue(
		new Response(null, { status: 400 }),
	);
	await expect(
		HostedProjectAuthPage({
			view: "signIn",
			searchParams: Promise.resolve(signed),
		}),
	).rejects.toThrow("redirect:/auth-error");
});

it("uses the first-party page for an allowlisted development accounts realm with an exact callback", async () => {
	const requestHeaders = new Headers({ [portalHeader]: "fixture-proof" });
	runtime.headers.mockResolvedValue(requestHeaders);
	const engine = engineConfiguration({
		emailPassword: true,
		googleProvider: null,
	});
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const result = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({ callbackUrl: "/account/security" }),
	});
	expect(runtime.withPortalHeadersEngine).toHaveBeenCalledWith(
		requestHeaders,
		expect.any(Function),
	);
	expect(result.type).toBe(HostedProjectAuth);
	expect(engine.dispatch.mock.calls[0]?.[0]?.url).toBe(
		`https://${accountsHostname}/api/auth/sdk/config`,
	);
	expect(result.props).toMatchObject({
		destination: "/account/security",
		basePath: "/api/auth/hosted-ui",
		showBroker: true,
	});
});

it("keeps an invalid reset callback on the verified hosted project and resolves an old interface link", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.getAuthEnvironment.mockResolvedValue({
		ALLAUTH_PROJECT_HOSTED_UI_PROJECT_IDS: project.id,
		EMAIL: { send: vi.fn() },
	});
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const destination =
		"/oauth2/continue?client_id=fixture&sig=fixture-signature";
	engine.readOAuthContext.mockImplementation(async () =>
		Response.json({ continueURL: destination }),
	);
	const page = (params: Awaited<HostedProjectAuthPageProps["searchParams"]>) =>
		HostedProjectAuthPage({
			view: "resetPassword",
			searchParams: Promise.resolve(params),
		});
	const status = await page({ error: "INVALID_TOKEN", returnTo: destination });
	expect(status.type).toBe(HostedProjectAuth);
	expect(status.props).toMatchObject({
		view: "resetPassword",
		resetStatus: "invalid",
		destination,
	});
	const missing = await page({});
	expect(missing.type).toBe(HostedProjectAuth);
	expect(missing.props).toMatchObject({ resetStatus: "missing" });
	const valid = await page({
		token: "fixture-reset-token",
		returnTo: destination,
	});
	expect(valid.type).toBe(HostedProjectAuth);
	expect(valid.props.resetStatus).toBeUndefined();
	const legacy = await page({ interface: "legacy", error: "INVALID_TOKEN" });
	expect(legacy.type).toBe(HostedProjectAuth);
	runtime.getAuthEnvironment.mockResolvedValue({});
	expect((await page({ error: "INVALID_TOKEN" })).type).toBe(HostedProjectAuth);
});

it("keeps a previously issued reset link on the verified accounts host when email delivery is unavailable", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	let engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const returnTo = "/account/security?from=reset";
	const searchParams = Promise.resolve({
		token: "fixture-reset-token",
		returnTo,
	});
	const opened = await HostedProjectAuthPage({
		view: "resetPassword",
		searchParams,
	});
	expect(opened.type).toBe(HostedProjectAuth);
	expect(opened.props).toMatchObject({
		view: "resetPassword",
		destination: returnTo,
		showRecovery: false,
		showEmail: false,
	});
	expect(opened.props.resetStatus).toBeUndefined();
	expect(engine.dispatch.mock.calls[0]?.[0].url).toBe(
		`https://${accountsHostname}/api/auth/sdk/config`,
	);
	const expired = await HostedProjectAuthPage({
		view: "resetPassword",
		searchParams: Promise.resolve({ error: "INVALID_TOKEN", returnTo }),
	});
	expect(expired.type).toBe(HostedProjectAuth);
	expect(expired.props).toMatchObject({
		resetStatus: "invalid",
		showRecovery: false,
	});
	expect(
		renderToStaticMarkup(
			await HostedProjectAuthPage({
				view: "forgotPassword",
				searchParams: Promise.resolve({ returnTo }),
			}),
		),
	).toContain("Sign-in option unavailable");
	engine = engineConfiguration({ emailPassword: false });
	expect(
		renderToStaticMarkup(
			await HostedProjectAuthPage({ view: "resetPassword", searchParams }),
		),
	).toContain("Sign-in option unavailable");
});

it("renders first-party forms for verified production projects independent of preview selection", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engineConfiguration({}), new Headers(), {
			kind: "accounts",
			project: { ...project, environment: "production" },
			hostname: accountsHostname,
		}),
	);
	const result = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({}),
	});
	expect(result.type).toBe(HostedProjectAuth);
});

it("checks the verified portal writer before rendering a legacy fallback on a stale deployment", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.getAuthEnvironment.mockResolvedValue({});
	runtime.withPortalHeadersEngine.mockRejectedValue(projectWriterUnavailable());

	const page = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({ interface: "legacy" }),
	});
	expect(page.type).toBe(HostedProjectUnavailable);
	expect(runtime.withPortalHeadersEngine).toHaveBeenCalledOnce();
});

it("switches registered production sign-in by the current writer and requires its exact preparation revision", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const production = {
		...project,
		environment: "production",
		workspaceId: "c61c3ddc-de6c-4fc8-b307-bd8bf308d859",
		schemaName: `allauth_project_${project.id.replaceAll("-", "")}`,
		projectEngineFenced: true,
	};
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project: production,
			hostname: accountsHostname,
		}),
	);
	const read = (
		params: Awaited<HostedProjectAuthPageProps["searchParams"]> = {},
	) =>
		HostedProjectAuthPage({
			view: "signIn",
			searchParams: Promise.resolve(params),
		});
	const prepare = (revision: number) =>
		runtime.getAuthEnvironment.mockResolvedValue({
			ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS: JSON.stringify({
				[production.id]: revision,
			}),
		});
	prepare(0);
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 0 });
	expect((await read()).type).toBe(HostedProjectAuth);
	runtime.readWriter.mockResolvedValue({ writer: "allauth", revision: 1 });
	expect((await read()).type).toBe(HostedProjectAuth);
	const expired = { client_id: "fixture", sig: "fixture", exp: "1" };
	await expect(read(expired)).rejects.toThrow("redirect:/auth-error");
	await expect(read({ ...expired, interface: "legacy" })).rejects.toThrow(
		"redirect:/auth-error",
	);
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 2 });
	expect((await read()).type).toBe(HostedProjectAuth);
	await expect(read(expired)).rejects.toThrow("redirect:/auth-error");
	runtime.readWriter.mockResolvedValue({ writer: "allauth", revision: 3 });
	expect((await read()).type).toBe(HostedProjectUnavailable);
	prepare(2);
	expect((await read()).type).toBe(HostedProjectAuth);
	runtime.getAuthEnvironment.mockResolvedValue({});
	expect((await read()).type).toBe(HostedProjectUnavailable);
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 4 });
	expect((await read()).type).toBe(HostedProjectAuth);
});

it("selects the SSO client with the destination page's verified project writer", async () => {
	const realm = {
		...project,
		workspaceId: platformWorkspaceId,
		schemaName: `allauth_project_${project.id.replaceAll("-", "")}`,
	};
	const env = { ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: project.id };
	const requestHeaders = new Headers({ [portalHeader]: "fixture-proof" });
	const bound = new Headers({ cookie: "fixture-session=opaque" });
	const engine = {
		dispatch: vi.fn(async (_request: Request) =>
			Response.json({ role: "owner" }),
		),
	};
	runtime.headers.mockResolvedValue(requestHeaders);
	runtime.portalSession.mockResolvedValue({
		user: { emailVerified: true },
		session: {},
	});
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(
			engine,
			bound,
			{ kind: "accounts", project: realm, hostname: accountsHostname },
			env,
		),
	);
	const page = () =>
		OrganizationSSOPage({ params: Promise.resolve({ id: "fixture-org" }) });
	for (const [writer, revision] of [
		["legacy", 0],
		["allauth", 1],
		["legacy", 2],
	] as const) {
		runtime.readWriter.mockResolvedValue({ writer, revision });
		const result = await page();
		expect(result.props.children[2]).toMatchObject({
			type: SSOManagement,
			props: {
				organizationId: "fixture-org",
				origin: `https://${accountsHostname}`,
				hosted: true,
			},
		});
	}
	const membershipRequest = engine.dispatch.mock.calls[0][0];
	expect(membershipRequest.url).toBe(
		`https://${accountsHostname}/api/auth/organization/get-active-member-role?organizationId=fixture-org`,
	);
	expect(membershipRequest.headers.get("cookie")).toBe(bound.get("cookie"));
	engine.dispatch.mockResolvedValueOnce(Response.json({ role: "member" }));
	await expect(page()).rejects.toThrow("not found");
});

it("only selects alternate sign-in methods when the verified project can offer them", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engineConfiguration({ emailPassword: false }), new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const username = await HostedProjectAuthPage({
		view: "signIn",
		searchParams: Promise.resolve({ method: "username" }),
	});
	expect(renderToStaticMarkup(username)).toContain(
		"Sign-in option unavailable",
	);
	const unconfigured = await HostedProjectAuthPage({
		view: "emailOtp",
		searchParams: Promise.resolve({}),
	});
	expect(renderToStaticMarkup(unconfigured)).toContain(
		"Sign-in option unavailable",
	);
	runtime.getAuthEnvironment.mockResolvedValue({
		ALLAUTH_PROJECT_HOSTED_UI_PROJECT_IDS: project.id,
		EMAIL: { send: vi.fn() },
	});
	const emailOtp = await HostedProjectAuthPage({
		view: "emailOtp",
		searchParams: Promise.resolve({ returnTo: "/account/security" }),
	});
	expect(emailOtp.type).toBe(HostedProjectAuth);
	expect(emailOtp.props).toMatchObject({
		view: "emailOtp",
		destination: "/account/security",
		showEmail: true,
		showPassword: false,
	});
});

it.each([
	["accounts", "fixture-project-accounts.allauth.co"],
	["accounts", accountsHostname],
	["frontend-api", "fixture-project-api.allauth.co"],
	["frontend-api", "frontend-api.fixture.example"],
] as const)("keeps selected %s capability and config responses first-party on %s", async (kind, hostname) => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.getAuthEnvironment.mockResolvedValue({
		ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: project.id,
		EMAIL_PROVIDER: "",
		CLOUDFLARE_ACCOUNT_ID: "",
		CLOUDFLARE_EMAIL_API_TOKEN: "",
	});
	const internal = {
		...project,
		workspaceId: platformWorkspaceId,
		schemaName: `allauth_project_${project.id.replaceAll("-", "")}`,
	};
	runtime.readWriter.mockResolvedValue({ writer: "allauth", revision: 1 });
	let engine = engineConfiguration({
		emailPassword: false,
		enterpriseSSO: false,
	});
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), { kind, hostname, project: internal }),
	);
	const read = (
		view: Parameters<typeof HostedProjectAuthPage>[0]["view"],
		params: Awaited<HostedProjectAuthPageProps["searchParams"]> = {},
	) => HostedProjectAuthPage({ view, searchParams: Promise.resolve(params) });

	const signedQuery = "client_id=fixture&resource=one&resource=two&sig=signed";
	const destination = `/oauth2/continue?${signedQuery}`;
	engine.readOAuthContext.mockImplementation(async () =>
		Response.json({ continueURL: destination }),
	);
	for (const [view, params] of [
		["signIn", { method: "username" }],
		["magicLink", {}],
		["emailOtp", {}],
		["forgotPassword", {}],
		["resetPassword", { token: "fixture-reset-token" }],
		["enterpriseSignIn", {}],
	] as const) {
		const page = await read(view, { returnTo: destination, ...params });
		expect(page.type).not.toBe(HostedProjectAuth);
		const html = renderToStaticMarkup(page);
		expect(html).toContain("Sign-in option unavailable");
		expect(html).toContain(
			`/sign-in?${new URLSearchParams({ returnTo: destination })}`,
		);
		expect(html).not.toContain("fixture-reset-token");
	}
	expect(engine.dispatch.mock.lastCall?.[0].url).toBe(
		`https://${hostname}/api/auth/sdk/config`,
	);
	expect(engine.readOAuthContext.mock.lastCall?.[0].url).toBe(
		`https://${hostname}/api/oauth/context?${signedQuery}`,
	);
	const follow = async (page: Awaited<ReturnType<typeof read>>) => {
		const href = /href="([^"]+)"/.exec(renderToStaticMarkup(page))?.[1];
		expect(href).toBeDefined();
		const target = new URL(href!, `https://${hostname}`);
		expect(target.pathname).toBe("/sign-in");
		return read("signIn", Object.fromEntries(target.searchParams));
	};
	const next = await follow(await read("emailOtp", { returnTo: destination }));
	expect(next.type).toBe(HostedProjectAuth);
	expect(next.props).toMatchObject({ destination });
	const local = await follow(await read("emailOtp"));
	expect(local.type).toBe(HostedProjectAuth);
	expect(local.props).toMatchObject({
		destination: kind === "accounts" ? "/console" : "/account",
	});
	for (const [view, params] of [
		["resetPassword", {}],
		["resetPassword", { error: "INVALID_TOKEN" }],
		["magicLinkSent", {}],
		["resetLinkSent", {}],
	] as const) {
		const page = await read(view, { returnTo: destination, ...params });
		expect(page.type).toBe(HostedProjectAuth);
		expect(page.props).toMatchObject({
			view,
			destination,
			showRecovery: false,
		});
	}

	engine = engineConfiguration({ emailPassword: true, enterpriseSSO: true });
	const reset = await read("resetPassword", { token: "fixture-reset-token" });
	expect(reset.type).toBe(HostedProjectAuth);
	expect(reset.props).toMatchObject({
		view: "resetPassword",
		showRecovery: false,
		showEmail: false,
	});
	expect((await read("enterpriseSignIn")).props).toMatchObject({
		showSso: true,
	});
	expect(renderToStaticMarkup(await read("forgotPassword"))).toContain(
		"Sign-in option unavailable",
	);
	engine = engineConfiguration({
		google: true,
		googleProvider: "google",
		emailPassword: false,
	});
	const directGoogle = await read("signIn");
	expect(directGoogle.type).toBe(HostedProjectAuth);
	expect(directGoogle.props).toMatchObject({
		showBroker: false,
		showPassword: false,
	});

	for (const failed of [
		new Response(null, { status: 503 }),
		new Response("not JSON"),
		Response.json(null),
		Response.json([]),
		Response.json({ emailPassword: "invalid" }),
	]) {
		engine.dispatch.mockResolvedValueOnce(failed);
		expect((await read("signIn")).type).toBe(HostedProjectUnavailable);
	}
	engine.dispatch.mockRejectedValueOnce(
		new Error("Fixture config read failed."),
	);
	expect((await read("signIn")).type).toBe(HostedProjectUnavailable);
	expect((await read("signIn", { interface: "legacy" })).type).toBe(
		HostedProjectAuth,
	);
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 2 });
	expect((await read("signIn")).type).toBe(HostedProjectAuth);
});

it("selects project MFA for a local callback and keeps unbound broker MFA on the standard page", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engineConfiguration({}), new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	const local = await HostedProjectAuthPage({
		view: "twoFactor",
		searchParams: Promise.resolve({ callbackUrl: "/account/security" }),
	});
	expect(local.type).toBe(HostedProjectAuth);
	expect(local.props).toMatchObject({
		view: "twoFactor",
		destination: "/account/security",
	});
	const signed = () =>
		HostedProjectAuthPage({
			view: "twoFactor",
			searchParams: Promise.resolve({
				allauth_mfa: "app-v1",
				client_id: "broker",
			}),
		});
	await expect(signed()).rejects.toThrow("redirect:/auth-error");
	runtime.headers.mockResolvedValue(new Headers());
	expect((await signed()).type).toBe(PlatformHostedAuth);
});

it("selects email status views only for an enabled hosted project without a bearer in the page query", async () => {
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	runtime.getAuthEnvironment.mockResolvedValue({
		ALLAUTH_PROJECT_HOSTED_UI_PROJECT_IDS: project.id,
		EMAIL: { send: vi.fn() },
	});
	const engine = engineConfiguration({ emailPassword: true });
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), {
			kind: "accounts",
			project,
			hostname: accountsHostname,
		}),
	);
	for (const view of [
		"verifyEmail",
		"resetLinkSent",
		"magicLinkSent",
	] as const) {
		const result = await HostedProjectAuthPage({
			view,
			searchParams: Promise.resolve({ callbackUrl: "/account/security" }),
		});
		expect(result.type).toBe(HostedProjectAuth);
		expect(result.props).toMatchObject({
			view,
			destination: "/account/security",
		});
	}
	const signedQuery = "client_id=fixture&resource=one&resource=two&sig=signed";
	const destination = `/oauth2/continue?${signedQuery}`;
	engine.readOAuthContext.mockImplementation(async () =>
		Response.json({ continueURL: destination }),
	);
	for (const parameter of ["callbackUrl", "returnTo"]) {
		const signed = await HostedProjectAuthPage({
			view: "verifyEmail",
			searchParams: Promise.resolve({ [parameter]: destination }),
		});
		expect(signed.type).toBe(HostedProjectAuth);
		expect(signed.props).toMatchObject({ destination });
		expect(engine.readOAuthContext.mock.lastCall?.[0].url).toBe(
			`https://${accountsHostname}/api/oauth/context?${signedQuery}`,
		);
	}

	runtime.withPortalHeadersEngine.mockClear();
	await expect(
		HostedProjectAuthPage({
			view: "verifyEmail",
			searchParams: Promise.resolve({
				callbackUrl: destination,
				token: "fixture",
			}),
		}),
	).rejects.toThrow("redirect:/auth-error");
	expect(runtime.withPortalHeadersEngine).toHaveBeenCalledOnce();

	runtime.getAuthEnvironment.mockResolvedValue({});
	const standard = await HostedProjectAuthPage({
		view: "resetLinkSent",
		searchParams: Promise.resolve({}),
	});
	expect(standard.type).toBe(HostedProjectAuth);
	expect(standard.props).toMatchObject({ view: "resetLinkSent" });
	expect(runtime.withPortalHeadersEngine).toHaveBeenCalledTimes(2);
});

it.each([
	"accounts",
	"frontend-api",
] as const)("follows the selected internal writer on the verified %s hostname", async (kind) => {
	runtime.getAuthEnvironment.mockResolvedValue({
		ALLAUTH_PROJECT_ENGINE_INTERNAL_ID: project.id,
	});
	runtime.headers.mockResolvedValue(
		new Headers({ [portalHeader]: "fixture-proof" }),
	);
	const engine = engineConfiguration({ emailPassword: true });
	const internal = {
		...project,
		workspaceId: platformWorkspaceId,
		schemaName: `allauth_project_${project.id.replaceAll("-", "")}`,
	};
	const hostname =
		kind === "accounts" ? accountsHostname : "frontend-api.fixture.example";
	let binding = {
		kind,
		project: internal,
		hostname,
	};
	runtime.withPortalHeadersEngine.mockImplementation(async (_headers, select) =>
		select(engine, new Headers(), binding),
	);
	const read = () =>
		HostedProjectAuthPage({
			view: "signIn",
			searchParams: Promise.resolve({}),
		});
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 0 });
	expect((await read()).type).toBe(HostedProjectAuth);
	runtime.readWriter.mockResolvedValue({ writer: "allauth", revision: 1 });
	const page = await read();
	expect(page.type).toBe(HostedProjectAuth);
	expect(page.props).toMatchObject({
		destination: kind === "accounts" ? "/console" : "/account",
	});
	expect(engine.dispatch.mock.lastCall?.[0].url).toBe(
		`https://${hostname}/api/auth/sdk/config`,
	);
	runtime.readWriter.mockResolvedValue({ writer: "legacy", revision: 2 });
	expect((await read()).type).toBe(HostedProjectAuth);
	runtime.readWriter.mockResolvedValue({ writer: "allauth", revision: 3 });
	expect((await read()).type).toBe(HostedProjectUnavailable);
	binding = {
		...binding,
		project: { ...internal, workspaceId: "customer-workspace" },
	};
	expect((await read()).type).toBe(HostedProjectAuth);
});
