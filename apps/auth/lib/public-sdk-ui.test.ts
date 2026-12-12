// @vitest-environment happy-dom
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import ReleasePage from "@/app/releases/[slug]/page";
import ReleasesPage from "@/app/releases/page";
import SdkPage from "@/app/sdk/page";
import { sdkReleases } from "./notifications/releases";

vi.mock("next-themes", () => ({
	useTheme: () => ({ resolvedTheme: "light", setTheme: vi.fn() }),
}));

// Exercise each release family before any new archive has been published.
vi.mock("./notifications/releases", async (importOriginal) => {
	const original =
		await importOriginal<typeof import("./notifications/releases")>();
	const react = original.sdkReleases[0];
	function fixture(family: "js" | "server", version: string) {
		const name = `@allauth/${family}` as const;
		const identity = original.sdkReleaseIdentity({ package: name, version });
		const root = "https://github.com/allauth-co/allauth-sdk";
		return {
			...react,
			package: name,
			version,
			id: identity.id,
			slug: identity.slug,
			title: `AllAuth ${identity.label} SDK ${version}`,
			summary: "Example package notes.",
			notes: ["Published a package."],
			compatibility: "backward-compatible",
			downloadUrl: `https://allauth.co/sdk/${identity.filename}`,
			sourceUrl: `${root}/tree/${identity.tag}/packages/${family}`,
			upgradeUrl: `${root}/blob/${identity.tag}/packages/${family}/README.md`,
			provenance: [],
		};
	}
	return {
		...original,
		sdkReleases: [
			react,
			fixture("js", "1.0.0"),
			fixture("server", "1.0.0"),
			fixture("js", "0.9.0"),
		],
	};
});

describe("SDK download choices", () => {
	it("offers one install command per available package and keeps prior downloads", () => {
		const html = renderToStaticMarkup(createElement(SdkPage));
		expect(html).toContain(
			`pnpm add @allauth/react@${sdkReleases[0].downloadUrl}`,
		);
		expect(html.match(/pnpm add /g)).toHaveLength(3);
		for (const family of ["js", "server"]) {
			expect(html).toContain(
				`pnpm add @allauth/${family}@https://allauth.co/sdk/allauth-${family}-1.0.0.tgz`,
			);
			expect(html).toContain(
				`/blob/${family}-v1.0.0/packages/${family}/README.md`,
			);
			expect(html).toContain(`/releases/tag/${family}-v1.0.0`);
		}
		expect(html).toContain(
			'href="https://allauth.co/sdk/allauth-js-0.9.0.tgz"',
		);
		expect(html).toContain('href="/releases/sdk-js-0-9-0"');
		expect(html).not.toContain(
			"pnpm add @allauth/js@https://allauth.co/sdk/allauth-js-0.9.0.tgz",
		);
	});

	it.each([
		"js",
		"server",
	])("keeps equal version numbers distinct on the %s package page", async (family) => {
		const slug = `sdk-${family}-1-0-0`;
		const release = renderToStaticMarkup(
			await ReleasePage({ params: Promise.resolve({ slug }) }),
		);
		const history = renderToStaticMarkup(createElement(ReleasesPage));
		for (const html of [release, history]) {
			expect(html).toContain(`@allauth/${family}`);
			expect(html).toContain(`/tree/${family}-v1.0.0/packages/${family}`);
		}
		expect(release).toContain(
			`/blob/${family}-v1.0.0/packages/${family}/README.md`,
		);
		expect(release).toContain(`/releases/tag/${family}-v1.0.0`);
		expect(release).not.toContain("/releases/tag/v1.0.0");
		expect(release).not.toContain("Install and upgrade guide");
	});

	it("keeps the React-only page when no standalone client is available", async () => {
		vi.resetModules();
		vi.doMock("./notifications/releases", async (importOriginal) => ({
			...(await importOriginal<typeof import("./notifications/releases")>()),
			sdkReleases: [sdkReleases[0]],
		}));
		try {
			const page = await import("@/app/sdk/page");
			const html = renderToStaticMarkup(createElement(page.default));
			expect(html).toContain("<h1>AllAuth React SDK</h1>");
			expect(html).toContain('href="/sdk/quickstart"');
			expect(html).not.toContain("@allauth/js");
			expect(html).not.toContain("@allauth/server");
			expect(html).not.toContain("latest-sdk-server");
		} finally {
			vi.doUnmock("./notifications/releases");
			vi.resetModules();
		}
	});
});
