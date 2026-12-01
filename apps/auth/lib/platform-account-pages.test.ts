import { beforeEach, expect, it, vi } from "vitest";
import { HostedProjectAuthPage } from "@/components/hosted-project-auth-page";
import { PlatformHostedAuth } from "@/components/platform-hosted-auth";

vi.mock("next/headers", () => ({ headers: async () => new Headers() }));
vi.mock("next/navigation", () => ({
	redirect: (url: string) => {
		throw new Error(url);
	},
}));
vi.mock("./auth-environment", () => ({
	getAuthEnvironment: async () => ({
		ALLAUTH_AUTH_URL: "https://platform.example",
	}),
}));
const runtime = vi.hoisted(() => ({
	portalSession: vi.fn(),
	withPortalHeadersEngine: vi.fn(),
}));
vi.mock("./domains/hosting", () => runtime);
beforeEach(() => vi.resetAllMocks());

it.each([
	"signUp",
	"forgotPassword",
	"verifyEmail",
	"emailOtp",
	"magicLink",
	"resetLinkSent",
	"magicLinkSent",
] as const)("serves %s through AllAuth on the platform origin", async (view) => {
	const result = await HostedProjectAuthPage({
		view,
		searchParams: Promise.resolve({ callbackUrl: "/device" }),
	});
	expect(result.type).toBe(PlatformHostedAuth);
	expect(result.props).toMatchObject({ view, destination: "/device" });
	expect(runtime.withPortalHeadersEngine).not.toHaveBeenCalled();
});
it("keeps expired reset links out of the password form and never forwards the token into a navigation link", async () => {
	const result = await HostedProjectAuthPage({
		view: "resetPassword",
		searchParams: Promise.resolve({ error: "INVALID_TOKEN" }),
	});
	expect(result.props).toMatchObject({
		view: "resetPassword",
		resetStatus: "invalid",
	});
});

it("keeps the platform device approval callback through a sign-in redirect", async () => {
	await expect(
		HostedProjectAuthPage({
			view: "authRedirect",
			searchParams: Promise.resolve({
				redirectTo: "https://platform.example/device?project=fixture-project",
			}),
		}),
	).rejects.toThrow(
		"/sign-in?callbackUrl=%2Fdevice%3Fproject%3Dfixture-project",
	);
});
