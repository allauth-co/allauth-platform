import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { test } from "node:test";

const root = process.cwd();
const { name } = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
assert.ok(["@allauth/auth-service", "docs"].includes(name), "Run from apps/auth or docs");
const publicDir = join(root, "public");
const isDocs = name === "docs";

// Fingerprints of the retired platform cards, Android icons, docs preview and brand kit.
const retiredDigests = new Set([
	"1b43fa07fec315c07a38decd6c19501844b31800460fdd3b3d6b999684eac04a",
	"24d338f95efb7d1da9585aab701fd228ee3997da64526235714082460c6d26f6",
	"2a976253eb0121b8aff10437ac7d039a2245bcbf127d00fd751216fd507f0ed3",
	"2ec66cc731c512c7393599f60f5bf96b6aba7b120452c7fb0bf3972e906baec6",
	"2f67bd2162e3546e5fc6156893423067a724bb58ad42469399f600b79eaa35be",
	"4d6cc78d2765e2c42f9a4da6c557cc3180b83640d6d458aa6864f7ed6adab39f",
	"5acfc33f670e4d107ad601cacb6f83d916115d5437025c4dd1aed45be4d1755e",
	"5deda82835a88a28a9ddf186a48469d3eb81c5a5ce5601c32d85041a965529d6",
	"5eb143fe29249767c0e6fb975322419052aaef9d3798288d0b0d1833af3a5a67",
	"66e3c7c40b2da03fd173b74045a4b8a0feeece127af6b970565e8bb50d377e81",
	"6acfde2c9d7cae4f1748d1f2661cda51e558e05a9f9881ef4daf8b019d1dc0c2",
	"6e26de3aec77c666b976a3b6c0fa2b45690633d82f3ff818f3c2826c55abeaaa",
	"792f5862f710b0fb306e368dc431a733432b57b7392e32667c46fe5e266e7f6a",
	"92c6aea040308f4e7466db67dc27f991fc2f046d9f658423df6ac2007bf1b9a5",
	"9721d38ef4e5b1d10754f20d8acdc2a478d77e907a1d6f075331481b7a1aafe2",
	"abe6fcdb22235b959dabced42b344ecd5b701a67d125af3477f2174de02b3857",
	"b9aa7f7f6ece4835809bd1aa8a982498910c789eb6aaa4ad7177ecdba6e887bc",
	"bdc1079ebb7c1e4b844266e1ca16eed6da0b82a4c3a24f67a5d80944093c4d2a",
	"c32ec5b306cfbd4a1c6280c430d05dc53427d12894c77a36749f1c11436b48c1",
	"c56f291bcafc69d3de67952e8f93447173062b8d60650fd62c5fad0696b6576b",
	"c86f9c70baee9b018852a7bfb9be344f02e2dcc94e88853dca8e8bc74e2d6b1e",
	"cc663401648fbbe4882c5e5878cc6d9f50c79f21ead4f34ea5df8d718019ea68",
	"cf7a9eff1f8b0d7092e89b82427fa29e8fd8a7292ad8bc221d636ea7ba88fe21",
	"fb0424085ce567b1b4fdf7f0b03ccc2736ca4e5004debaf79ebb1e574107e252",
	"fb6f86a46d01fb8714452ac01a349f0d520cb3ea6500224e46e1f9e6f1fd04b3",
]);

async function checkAssets(directory) {
	for (const entry of await readdir(directory, { withFileTypes: true })) {
		const path = join(directory, entry.name);
		if (entry.isDirectory()) {
			await checkAssets(path);
		} else {
			const file = relative(publicDir, path);
			assert.doesNotMatch(file, /better[\s_-]?auth/i, file);
			if (/\.(?:ico|png|svg|webp|zip)$/i.test(entry.name)) {
				const digest = createHash("sha256").update(await readFile(path)).digest("hex");
				assert.ok(!retiredDigests.has(digest), `Inherited artwork in ${file}`);
			}
		}
	}
}

test("shipped public assets exclude inherited artwork, even if renamed", () => checkAssets(publicDir));

test("both AllAuth manifests resolve to PNG icons at their advertised sizes", async () => {
	for (const theme of ["", "light/"]) {
		const manifest = JSON.parse(await readFile(join(publicDir, "favicon", theme, "site.webmanifest"), "utf8"));
		assert.equal(manifest.name, "AllAuth");
		assert.equal(manifest.short_name, "AllAuth");
		for (const size of [192, 512]) {
			const icon = manifest.icons.find(item => item.sizes === `${size}x${size}`);
			const url = new URL(icon?.src, "https://assets.example.test");
			assert.equal(url.origin, "https://assets.example.test");
			assert.equal(url.pathname, `/favicon/${theme}android-chrome-${size}x${size}.png`);
			assert.ok(url.searchParams.has("v"), "Version the replacement icon to refresh installed caches");
			const contents = await readFile(join(publicDir, url.pathname));
			assert.equal(contents.subarray(1, 4).toString("ascii"), "PNG");
			assert.equal(contents.readUInt32BE(16), size);
			assert.equal(contents.readUInt32BE(20), size);
		}
	}
});

test("first-party entry points and social cards identify AllAuth", async () => {
	const files = isDocs
		? ["app/page.allauth.tsx", "app/layout.allauth.tsx", "lib/metadata.ts"]
		: ["app/page.tsx", "app/self-host/page.tsx", "components/marketing/homepage.tsx", "components/marketing/identity-demo.tsx"];
	for (const file of files) {
		const source = await readFile(join(root, file), "utf8");
		assert.doesNotMatch(source, /better[ _-]?auth/i, file);
	}
});
