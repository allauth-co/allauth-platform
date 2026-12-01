import assert from "node:assert/strict";
import { access, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";

const build = ".next";
const output = join(build, "server", "app");
const file = path => readFile(path, "utf8");
const guides = (await readdir("content/docs/integrations"))
	.filter(name => /^allauth-[a-z0-9-]+\.mdx$/.test(name)).map(name => name.slice(0, -4));
const pages = guides.map(guide => "/docs/integrations/" + guide);
const markdown = pages.map(page => "/llms.mdx" + page);
const localPages = new Set(["/", "/brand", ...pages]);

test("the published route table contains only AllAuth content and Next error pages", async () => {
	const { routes, dynamicRoutes } = JSON.parse(await file(join(build, "prerender-manifest.json")));
	const published = Object.keys(routes).filter(path => !path.startsWith("/_"));
	assert.deepEqual(new Set(published), new Set([...localPages, ...markdown, "/llms.txt", "/sitemap.xml"]));
	const appRoutes = Object.values(JSON.parse(await file(join(build, "app-path-routes-manifest.json")))).filter(path => !path.startsWith("/_"));
	assert.deepEqual(new Set(appRoutes), new Set(["/", "/brand", "/docs/integrations/[guide]", "/llms.mdx/docs/integrations/[guide]", "/llms.txt", "/sitemap.xml"]));
	for (const route of Object.values(dynamicRoutes)) assert.equal(route.fallback, false);
});

test("the rendered guide directory, search, indexes and guide links resolve to published content", async () => {
	const index = await file(join(output, "index.html"));
	const sitemap = await file(join(output, "sitemap.xml.body"));
	const llms = await file(join(output, "llms.txt.body"));
	assert.match(index, /type="search"/);
	assert.match(index, /href="https:\/\/allauth\.co\/sign-in"/);
	for (const [i, path] of pages.entries()) {
		assert.ok(index.includes(`href="${path}"`), path);
		assert.ok(sitemap.includes(`${path}</loc>`), path);
		assert.ok(llms.includes(`${markdown[i]})`), path);
		const html = await file(join(output, path + ".html"));
		const source = await file(join(output, markdown[i] + ".body"));
		assert.doesNotMatch(html + source, /better[ _-]?auth/i, path);
		for (const [, href] of html.matchAll(/<a\b[^>]*\bhref="([^"]+)"/g)) {
			if (href.startsWith("#")) continue;
			const url = new URL(href, "https://docs.example.test" + path);
			if (url.hostname === "docs.example.test") assert.ok(localPages.has(url.pathname), `${path} links to ${href}`);
			if (url.hostname === "github.com" && url.pathname.startsWith("/allauth-co/allauth-platform/blob/main/")) {
				await access(join("..", decodeURIComponent(url.pathname.slice("/allauth-co/allauth-platform/blob/main/".length))));
			}
		}
	}
});

test("brand downloads and supported legacy URLs resolve to AllAuth assets or first-party destinations", async () => {
	const html = await file(join(output, "brand.html"));
	for (const name of ["allauth-icon.svg", "allauth-icon.png", "allauth-logo-wide.svg", "allauth-logo-wide.png", "allauth-brand-assets.zip"]) {
		assert.ok(html.includes(`href="/brand/${name}"`), name);
		await access(join("public/brand", name));
	}
	const { redirects, rewrites } = JSON.parse(await file(join(build, "routes-manifest.json")));
	const destinations = new Map(redirects.map(route => [route.source, route.destination]));
	assert.equal(destinations.get("/branding/better-auth-brand-assets.zip"), "/brand/allauth-brand-assets.zip");
	assert.equal(destinations.get("/pricing"), "https://allauth.co/pricing");
	assert.equal(destinations.get("/legal/privacy"), "https://allauth.co/privacy");
	for (const route of rewrites.beforeFiles) assert.equal(route.destination, "/llms.mdx/docs/integrations/:guide");
});
