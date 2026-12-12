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

it("keeps the hosted SMS challenge ahead of membership selection", async () => {
	const fetcher = vi
		.fn()
		.mockResolvedValueOnce(
			Response.json({ task: "verify-sms", suffix: "4567" }),
		)
		.mockResolvedValueOnce(
			Response.json({
				sms: true,
				smsSecondFactor: true,
				challenge: false,
				suffix: null,
				siteKey: null,
			}),
		)
		.mockResolvedValueOnce(Response.json({ id: "challenge" }))
		.mockResolvedValueOnce(
			Response.json({
				task: "select-organization",
				organizations: [{ id: "one", name: "Member organization" }],
				hasMore: false,
			}),
		);
	vi.stubGlobal("fetch", fetcher);
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const element = document.createElement("div");
	document.body.appendChild(element);
	const root = createRoot(element);
	const basePath = "/api/auth/hosted-ui";
	async function submit(value: string) {
		const input = element.querySelector("input")!;
		await act(async () => {
			Object.getOwnPropertyDescriptor(
				HTMLInputElement.prototype,
				"value",
			)!.set!.call(input, value);
			input.dispatchEvent(new Event("input", { bubbles: true }));
		});
		await act(async () =>
			element.querySelector<HTMLButtonElement>('[type="submit"]')!.click(),
		);
	}
	try {
		await act(async () =>
			root.render(
				createElement(HostedSessionTasks, {
					basePath,
					destination: "/account",
				}),
			),
		);
		expect(element.textContent).toContain("4567");
		await submit("+61400004567");
		expect(fetcher).toHaveBeenCalledWith(
			basePath + "/phone-number/send-otp",
			expect.objectContaining({
				body: JSON.stringify({
					phone: "+61400004567",
					purpose: "second-factor",
				}),
			}),
		);
		expect(element.textContent).not.toContain("Member organization");
		await submit("123456");
		expect(fetcher).toHaveBeenCalledWith(
			basePath + "/session-tasks/verify-sms",
			expect.objectContaining({
				body: JSON.stringify({ id: "challenge", code: "123456" }),
			}),
		);
		expect(element.textContent).toContain("Member organization");
	} finally {
		await act(async () => root.unmount());
		element.remove();
		vi.unstubAllGlobals();
	}
});

/** @see ../../../../docs/content/docs/integrations/allauth-session-tasks.mdx */
it("allows a retry after a mistyped authenticator code and clears setup details when verification expires", async () => {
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
			Response.json(
				{ code: "INVALID_CODE", message: "Invalid code" },
				{ status: 401 },
			),
		)
		.mockResolvedValueOnce(
			Response.json(
				{
					code: "SESSION_TASK_EXPIRED",
					message: "Start sign-in again to continue.",
				},
				{ status: 401 },
			),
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
		expect(element.textContent).toContain("abcde-fghij");
		await click("Verify and sign in");
		expect(element.querySelector('[role="alert"]')?.textContent).toBe(
			"Start sign-in again to continue.",
		);
		expect(element.textContent).not.toContain("ABCDEFGH");
		expect(element.textContent).not.toContain("abcde-fghij");
		expect(element.querySelector("svg")).toBeNull();
		expect(element.querySelector("form")).toBeNull();
		expect(element.querySelector("a")?.getAttribute("href")).toBe("/sign-in");
	} finally {
		await act(async () => root.unmount());
		element.remove();
		vi.unstubAllGlobals();
	}
});
