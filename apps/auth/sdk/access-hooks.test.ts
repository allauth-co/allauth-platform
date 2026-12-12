// @vitest-environment happy-dom
// @vitest-environment-options {"url":"https://app.example"}

import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AllAuthClient } from "./ui";
import {
	AllAuthProvider,
	useAllAuth,
	useMembership,
	useOrganization,
	useOrganizationList,
	usePermission,
	useSession,
	useUser,
} from "./ui";

const capabilities = {
	emailPassword: true,
	google: false,
	organizations: true,
	twoFactor: true,
};
const signedIn = {
	session: { id: "session", activeOrganizationId: "primary" },
	user: { id: "member", username: "grace", publicMetadata: { theme: "dark" } },
};
const member = {
	id: "membership",
	userId: "member",
	organizationId: "primary",
	role: "owner",
};
const organization = { id: "primary", name: "Example" };
let container: HTMLDivElement;
let root: Root;
let client: AllAuthClient;
let permission: ReturnType<typeof usePermission>;
let session: ReturnType<typeof useSession>;
let user: ReturnType<typeof useUser>;
let getSession: () => Response;
let check: (body: unknown, signal: AbortSignal) => Response | Promise<Response>;
const requests = vi.fn(async (input: string, options: RequestInit) => {
	switch (new URL(input).pathname) {
		case "/api/allauth/get-session":
			return getSession();
		case "/api/allauth/organization/has-permission":
			return check(
				JSON.parse(String(options.body)),
				options.signal as AbortSignal,
			);
		case "/api/allauth/organization/join-managed":
			return Response.json({ member });
		case "/api/allauth/organization/get-active-member":
			return Response.json(member);
		case "/api/allauth/organization/list":
			return Response.json([organization]);
		case "/api/allauth/organization/get-full-organization":
			return Response.json(organization);
		default:
			return Response.json({}, { status: 404 });
	}
});

function Probe({ scope }: { scope?: string }) {
	client = useAllAuth().client;
	session = useSession();
	user = useUser();
	permission = usePermission({ invitation: ["create"] }, scope);
	return null;
}

function Membership() {
	const active = useOrganization();
	const list = useOrganizationList();
	const membership = useMembership();
	return [active.data?.name, list.data?.length, membership.data?.role].join(
		" ",
	);
}

async function render(scope?: string, includeMembership = false) {
	await act(async () => {
		root.render(
			createElement(AllAuthProvider, {
				capabilities,
				children: [
					createElement(Probe, { key: "user", scope }),
					includeMembership && createElement(Membership, { key: "membership" }),
				],
			}),
		);
	});
}

beforeEach(() => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	vi.stubGlobal("fetch", requests.mockClear());
	getSession = () => Response.json(signedIn);
	check = vi.fn(() => Response.json({ success: true }));
	container = document.createElement("div");
	root = createRoot(container);
});

afterEach(async () => {
	await act(async () => root.unmount());
	vi.unstubAllGlobals();
});

describe("shared access hooks", () => {
	it("coalesces the provider session and reads membership and scoped permission", async () => {
		await render(undefined, true);
		expect(
			requests.mock.calls.filter(([url]) => url.endsWith("/get-session")),
		).toHaveLength(1);
		expect(user).toMatchObject({ isSignedIn: true, user: signedIn.user });
		expect(session.data?.session.id).toBe("session");
		expect(container.textContent).toBe("Example 1 owner");
		expect(check).toHaveBeenCalledWith(
			{ organizationId: "primary", permissions: { invitation: ["create"] } },
			expect.anything(),
		);
		expect(permission.allowed).toBe(true);
		await render(undefined, true);
		expect(check).toHaveBeenCalledTimes(1);
	});

	it("discards stale permission responses as soon as a new scope is selected", async () => {
		await render();
		expect(permission.allowed).toBe(true);
		const stale = Promise.withResolvers<Response>();
		const pending = vi.fn(
			(_body: unknown, _signal: AbortSignal) => stale.promise,
		);
		check = pending;
		await render("other");
		expect(permission).toMatchObject({ allowed: false, isPending: true });
		check = () => Response.json({ success: false });
		await render("third");
		expect(pending.mock.calls[0]?.[1].aborted).toBe(true);
		await act(async () => stale.resolve(Response.json({ success: true })));
		expect(permission).toMatchObject({ allowed: false, isPending: false });
	});

	it("rechecks access after a membership mutation and fails closed when rate limited", async () => {
		await render();
		check = () => Response.json({ code: "LIMITED" }, { status: 429 });
		await act(async () => {
			await client.organization.joinManaged({ organizationId: "secondary" });
		});
		expect(permission).toMatchObject({
			allowed: false,
			error: { status: 429 },
		});
		check = () => Response.json({ success: true });
		await act(async () => permission.refetch());
		expect(permission.allowed).toBe(true);
		getSession = () => Response.json({}, { status: 503 });
		await act(async () => session.refetch());
		expect(user).toMatchObject({
			isSignedIn: undefined,
			user: null,
			error: { status: 503 },
		});
		expect(permission).toMatchObject({
			allowed: false,
			error: { status: 503 },
		});
	});

	it("does not request permissions for signed-out users even with an explicit scope", async () => {
		getSession = () => Response.json(null);
		await render("primary");
		expect(user).toMatchObject({ isSignedIn: false, user: null });
		expect(check).not.toHaveBeenCalled();
		expect(permission).toMatchObject({
			allowed: false,
			isPending: false,
			error: null,
		});
	});
});
