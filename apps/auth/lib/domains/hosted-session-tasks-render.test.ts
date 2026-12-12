// @vitest-environment happy-dom
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { HostedSessionTasks } from "@/components/hosted-session-tasks";

vi.mock("@/components/hosted-project-forms", () => ({
	HostedProjectCard: ({
		children,
		footer,
	}: {
		children: React.ReactNode;
		footer: React.ReactNode;
	}) => createElement("section", {}, children, footer),
}));
vi.mock("@/sdk/react", () => ({ withAuthReturnTo: (path: string) => path }));

it("selects a membership and presents setup and one-time backup codes before checking an authenticator", async () => {
	const fetcher = vi
		.fn()
		.mockResolvedValueOnce(
			Response.json({
				task: "select-organization",
				organizations: [{ id: "org", name: "Example organization" }],
				hasMore: false,
			}),
		)
		.mockResolvedValueOnce(
			Response.json({ task: "enroll-mfa", passwordRequired: false }),
		)
		.mockResolvedValueOnce(
			Response.json({
				totpURI: "otpauth://totp/Fixture?secret=ABCDEFGH",
				backupCodes: ["abcde-fghij"],
			}),
		)
		.mockResolvedValueOnce(
			Response.json({ message: "Invalid code" }, { status: 401 }),
		);
	vi.stubGlobal("fetch", fetcher);
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const element = document.createElement("div");
	document.body.appendChild(element);
	const root = createRoot(element);
	const path = "/api/auth/hosted-ui";
	const click = async (title: string) => {
		const button = [...element.querySelectorAll("button")].find(
			(item) => item.textContent === title,
		);
		expect(button).toBeDefined();
		await act(async () => button!.click());
	};
	try {
		await act(async () =>
			root.render(
				createElement(HostedSessionTasks, {
					basePath: path,
					destination: "/account",
				}),
			),
		);
		await click("Example organization");
		expect(fetcher).toHaveBeenCalledWith(
			path + "/session-tasks/select-organization",
			expect.objectContaining({
				method: "POST",
				credentials: "same-origin",
				body: JSON.stringify({ organizationId: "org" }),
			}),
		);
		await click("Set up authenticator app");
		expect(element.textContent).toContain("abcde-fghij");
		expect(element.textContent).toContain("ABCDEFGH");
		await act(async () => {
			element.querySelector<HTMLInputElement>('[type="checkbox"]')!.click();
			element.querySelector<HTMLInputElement>('[name="code"]')!.value =
				"123456";
		});
		await click("Verify and sign in");
		expect(fetcher).toHaveBeenCalledWith(
			path + "/session-tasks/verify-mfa",
			expect.objectContaining({ body: JSON.stringify({ code: "123456" }) }),
		);
		expect(element.querySelector('[role="alert"]')?.textContent).toBe(
			"Invalid code",
		);
	} finally {
		await act(async () => root.unmount());
		element.remove();
		vi.unstubAllGlobals();
	}
});
