import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
	verifyLocalSdkArchives,
	verifyPublicSdkReleases,
} from "./verify-public-sdk-releases.mjs";

const sha256 = "a".repeat(64);
const integrity = { "allauth-react-1.4.3.tgz": sha256 };
const archiveSizes = { "allauth-react-1.4.3.tgz": 123 };
const checksum = `${sha256}  allauth-react-1.4.3.tgz\n`;
const published = {
	tag_name: "v1.4.3",
	draft: false,
	prerelease: false,
	immutable: true,
	body: "Verified release notes.",
	html_url: "https://github.com/thegarty/allauth-sdk/releases/tag/v1.4.3",
	assets: [
		{
			name: "allauth-react-1.4.3.tgz",
			digest: `sha256:${sha256}`,
			state: "uploaded",
			size: 123,
		},
		{
			name: "allauth-react-1.4.3.tgz.sha256",
			digest: `sha256:${createHash("sha256").update(checksum).digest("hex")}`,
			state: "uploaded",
			size: checksum.length,
		},
	],
};

function portableRelease(family) {
	const filename = `allauth-${family}-1.4.3.tgz`;
	const tag = `${family}-v1.4.3`;
	const checksum = `${sha256}  ${filename}\n`;
	return {
		...published,
		tag_name: tag,
		html_url: `https://github.com/allauth-co/allauth-sdk/releases/tag/${tag}`,
		assets: [
			{ ...published.assets[0], name: filename },
			{
				...published.assets[1],
				name: `${filename}.sha256`,
				size: checksum.length,
				digest: `sha256:${createHash("sha256").update(checksum).digest("hex")}`,
			},
		],
	};
}

test("React, JavaScript and server releases may use the same version but retain distinct archives", () => {
	const releases = [
		published,
		portableRelease("js"),
		portableRelease("server"),
	];
	const all = Object.fromEntries(
		releases.map(({ assets }) => [assets[0].name, sha256]),
	);
	const sizes = Object.fromEntries(
		releases.map(({ assets }) => [assets[0].name, 123]),
	);
	assert.equal(verifyPublicSdkReleases(all, releases, sizes), 3);
	for (const omitted of releases) {
		const partial = { ...all };
		delete partial[omitted.assets[0].name];
		assert.throws(
			() => verifyPublicSdkReleases(partial, releases, sizes),
			/SDK publication/,
		);
		assert.throws(
			() =>
				verifyPublicSdkReleases(
					all,
					releases.filter((item) => item !== omitted),
					sizes,
				),
			/SDK publication/,
		);
		assert.throws(
			() => verifyPublicSdkReleases(all, [...releases, omitted], sizes),
			/SDK publication/,
		);
	}
	const crossed = { ...releases[1], assets: releases[2].assets };
	assert.throws(
		() =>
			verifyPublicSdkReleases(all, [published, crossed, releases[2]], sizes),
		/SDK publication/,
	);
});

test("unknown packages, invalid archives and unexpected assets cannot escape retention checks", () => {
	const unknown = portableRelease("other");
	for (const release of [
		unknown,
		{ ...published, tag_name: "renamed-v1.4.3" },
	]) {
		assert.throws(
			() =>
				verifyPublicSdkReleases(integrity, [published, release], archiveSizes),
			/SDK publication/,
		);
	}
	const extra = {
		...published,
		assets: [...published.assets, ...unknown.assets],
	};
	assert.throws(
		() => verifyPublicSdkReleases(integrity, [extra], archiveSizes),
		/checksum asset/,
	);
	for (const filename of [
		unknown.assets[0].name,
		"../allauth-js-1.4.3.tgz",
		"allauth-js-01.4.3.tgz",
		"allauth-server-1.4.3-.tgz",
	]) {
		assert.throws(
			() =>
				verifyPublicSdkReleases(
					{ ...integrity, [filename]: sha256 },
					[published, unknown],
					archiveSizes,
				),
			/invalid archive filename/,
		);
	}
	assert.throws(
		() =>
			verifyPublicSdkReleases(
				{ [published.assets[0].name]: "a" },
				[published],
				archiveSizes,
			),
		/invalid checksum/,
	);
});

test("the local SDK directory matches every retained filename and checksum", async (t) => {
	const directory = await mkdtemp(join(tmpdir(), "allauth-retention-"));
	t.after(() => rm(directory, { recursive: true, force: true }));
	const filename = "allauth-js-1.4.3.tgz";
	const bytes = "immutable archive";
	const digest = createHash("sha256").update(bytes).digest("hex");
	const entries = { [filename]: digest };
	await assert.rejects(verifyLocalSdkArchives(entries, directory), /missing/);
	await writeFile(join(directory, filename), bytes);
	assert.deepEqual(await verifyLocalSdkArchives(entries, directory), {
		[filename]: bytes.length,
	});
	await assert.rejects(
		verifyLocalSdkArchives({ [filename]: sha256 }, directory),
		/checksum/,
	);
	await writeFile(join(directory, filename + ".sha256"), "wrong checksum");
	await assert.rejects(
		verifyLocalSdkArchives(entries, directory),
		/checksum asset/,
	);
	await writeFile(
		join(directory, filename + ".sha256"),
		`${digest}  ${filename}\n`,
	);
	assert.deepEqual(await verifyLocalSdkArchives(entries, directory), {
		[filename]: bytes.length,
	});
	await writeFile(join(directory, "allauth-react-1.0.0.tgz"), bytes);
	await assert.rejects(verifyLocalSdkArchives(entries, directory), /retain/);
});

test("release publication requires the immutable public tag and exact package digest", () => {
	assert.equal(
		verifyPublicSdkReleases(integrity, [published], archiveSizes),
		1,
	);
	const canonical = {
		...published,
		html_url: "https://github.com/allauth-co/allauth-sdk/releases/tag/v1.4.3",
	};
	assert.equal(
		verifyPublicSdkReleases(integrity, [canonical], archiveSizes),
		1,
	);
	assert.throws(
		() =>
			verifyPublicSdkReleases(
				integrity,
				[
					{
						...canonical,
						html_url:
							"https://github.com/example/allauth-sdk/releases/tag/v1.4.3",
					},
				],
				archiveSizes,
			),
		/SDK publication/,
	);
});

test("repository transfer accepts canonical and retained release URLs without trusting another repository or tag", () => {
	assert.equal(
		verifyPublicSdkReleases(
			integrity,
			[
				{
					...published,
					html_url:
						"https://github.com/allauth-co/allauth-sdk/releases/tag/v1.4.3",
				},
			],
			archiveSizes,
		),
		1,
	);
	assert.equal(
		verifyPublicSdkReleases(integrity, [published], archiveSizes),
		1,
	);
	for (const html_url of [
		"https://github.com/another-owner/allauth-sdk/releases/tag/v1.4.3",
		"https://github.com/allauth-co/allauth-sdk/releases/tag/v1.4.4",
		"https://github.com/allauth-co/another-sdk/releases/tag/v1.4.3",
	]) {
		assert.throws(
			() =>
				verifyPublicSdkReleases(
					integrity,
					[{ ...published, html_url }],
					archiveSizes,
				),
			/SDK publication/,
		);
	}
});

test("unpublished, draft, mutable, mismatched and incomplete releases block publication", () => {
	for (const releases of [
		[],
		[{ ...published, draft: true }],
		[{ ...published, immutable: false }],
		[
			{
				...published,
				assets: [
					{
						name: "allauth-react-1.4.3.tgz",
						digest: `sha256:${"b".repeat(64)}`,
					},
				],
			},
		],
		[{ ...published, assets: published.assets.slice(0, 1) }],
	]) {
		assert.throws(
			() => verifyPublicSdkReleases(integrity, releases, archiveSizes),
			/SDK publication/,
		);
	}
});

test("a named checksum is insufficient when its contents, upload state or size differ", () => {
	for (const patch of [
		{ digest: `sha256:${"c".repeat(64)}` },
		{ state: "new" },
		{ size: checksum.length + 1 },
	]) {
		const release = {
			...published,
			assets: [published.assets[0], { ...published.assets[1], ...patch }],
		};
		assert.throws(
			() => verifyPublicSdkReleases(integrity, [release], archiveSizes),
			/SDK publication/,
		);
	}
});

test("previously public SDK versions cannot disappear from the service archive catalog", () => {
	assert.throws(
		() => verifyPublicSdkReleases({}, [published], {}),
		/SDK publication/,
	);
	const previous = {
		...published,
		tag_name: "v1.4.2",
		html_url: "https://github.com/thegarty/allauth-sdk/releases/tag/v1.4.2",
		assets: [
			{ name: "allauth-react-1.4.2.tgz", digest: `sha256:${"d".repeat(64)}` },
		],
	};
	assert.throws(
		() =>
			verifyPublicSdkReleases(integrity, [previous, published], archiveSizes),
		/SDK publication/,
	);
});
