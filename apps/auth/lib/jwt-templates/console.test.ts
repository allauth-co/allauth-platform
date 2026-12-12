// @vitest-environment happy-dom
import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { JwtTemplates } from "@/components/console/jwt-templates";
import type { TemplateSettings } from "./settings";

const issuer =
	"https://auth.fixture.example/api/projects/example/jwt-templates/fixture";
const audience = "https://reports.fixture.example";
const model: TemplateSettings = {
	issuer,
	jwksUrl: issuer + "/jwks",
	kid: "fixture-key",
	previousUntil: null,
	version: 1,
	audiences: [audience],
	canManage: true,
	environment: "production",
	templates: [
		{ name: "reports", enabled: false, claims: [], ttlSeconds: 120, audience },
	],
};
afterEach(() => {
	vi.unstubAllGlobals();
});
it("uses synthetic previews and resets production confirmation whenever the draft changes", async () => {
	vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
	const api = vi.fn(async (path: string, init: RequestInit) => {
		expect(path).toMatch(
			/^\/api\/admin\/projects\/(example|second)\/jwt-templates$/,
		);
		expect(init.credentials).toBe("same-origin");
		if (init.method === "PATCH")
			return Response.json({
				...model,
				version: 2,
				templates: [
					{ ...model.templates[0], enabled: true, claims: ["email"] },
				],
			});
		return Response.json({ ...model, canManage: !path.includes("second") });
	});
	vi.stubGlobal("fetch", api);
	const container = document.createElement("div");
	document.body.appendChild(container);
	const root = createRoot(container);
	const click = async (label: string) => {
		const checkbox = [...container.querySelectorAll("label")]
			.find((item) => item.textContent?.includes(label))
			?.querySelector("input");
		expect(checkbox).toBeTruthy();
		await act(async () => checkbox?.click());
	};
	const submit = () =>
		container.querySelector<HTMLButtonElement>('button[type="submit"]');
	try {
		await act(async () =>
			root.render(createElement(JwtTemplates, { project: "example" })),
		);
		expect(container.querySelector("pre")?.textContent).toContain(
			"unsigned-preview",
		);
		expect(container.querySelector("pre")?.textContent).not.toContain(
			"alex@example.invalid",
		);
		await click("Enable issuance");
		expect(submit()?.disabled).toBe(true);
		await click("confirm these production changes");
		expect(submit()?.disabled).toBe(false);
		await click("Verified email");
		expect(submit()?.disabled).toBe(true);
		expect(container.querySelector("pre")?.textContent).toContain(
			"alex@example.invalid",
		);
		expect(api).toHaveBeenCalledTimes(1);
		await click("confirm these production changes");
		await act(async () => submit()?.click());
		expect(api).toHaveBeenCalledTimes(2);
		expect(JSON.parse(String(api.mock.calls[1]?.[1].body))).toEqual({
			version: 1,
			rotate: false,
			confirmProduction: true,
			templates: [{ ...model.templates[0], enabled: true, claims: ["email"] }],
		});
		expect(container.textContent).toContain("JWT templates saved.");
		await act(async () =>
			root.render(createElement(JwtTemplates, { project: "second" })),
		);
		expect(container.querySelector("fieldset")?.disabled).toBe(true);
		expect(container.querySelector("button")).toBeNull();
		expect(container.textContent).not.toContain("JWT templates saved.");
	} finally {
		await act(async () => root.unmount());
		container.remove();
	}
});
