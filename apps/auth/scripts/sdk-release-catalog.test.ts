import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import type { SdkPackage, SdkRelease } from "../lib/notifications/releases";
import {
	sdkReleaseIdentity,
	sdkReleases,
	sdkUpdateAvailable,
} from "../lib/notifications/releases";
import { sdkRepositoryUrl } from "../lib/public-site";
import sdkPackage from "../lib/published-sdk.json";
import {
	sdkArchiveIdentity,
	verifyLocalSdkArchives,
} from "./verify-public-sdk-releases.mjs";

const sdkVersionsBeforeRepositoryTransfer = /^1\.(?:[0-3]\.\d+|4\.[0-6])$/;

function indexReleases<T extends Pick<SdkRelease, "package" | "version">>(
	releases: readonly T[],
) {
	const index = new Map<string, T>();
	for (const release of releases) {
		const { filename, packageName } = sdkReleaseIdentity(release);
		assert.ok(
			!index.has(filename),
			`Duplicate SDK version ${packageName}@${release.version}`,
		);
		index.set(filename, release);
	}
	return index;
}

test("a version is unique within the package, including legacy React entries", () => {
	const packages = [
		{ version: "1.0.0" },
		{ package: "@allauth/js", version: "1.0.0" },
		{ package: "@allauth/server", version: "1.0.0" },
	] as const;
	assert.equal(indexReleases(packages).size, 3);
	for (const name of [
		"@allauth/react",
		"@allauth/js",
		"@allauth/server",
	] as const) {
		assert.throws(
			() => indexReleases([...packages, { package: name, version: "1.0.0" }]),
			/Duplicate SDK version/,
		);
	}
	assert.throws(
		() =>
			indexReleases([
				{ package: "@allauth/unknown" as SdkPackage, version: "1.0.0" },
			]),
		/Unknown SDK package/,
	);
});

test("the default SDK stays React and each package announces only its newest version", () => {
	assert.equal(
		sdkReleaseIdentity(sdkReleases[0]).packageName,
		"@allauth/react",
	);
	assert.equal(sdkReleases[0].version, sdkPackage.version);
	assert.equal(
		new Set(sdkReleases.map((release) => release.id)).size,
		sdkReleases.length,
	);
	assert.equal(
		new Set(sdkReleases.map((release) => release.slug)).size,
		sdkReleases.length,
	);
	const latest = new Map<SdkPackage, SdkRelease>();
	for (const release of sdkReleases) {
		const { packageName } = sdkReleaseIdentity(release);
		const current = latest.get(packageName);
		if (current) {
			assert.equal(
				sdkUpdateAvailable(current.version, release.version),
				false,
				`${packageName} must list its latest release first`,
			);
			assert.equal(release.announce, false, "older SDK releases remain silent");
			continue;
		}
		latest.set(packageName, release);
		assert.ok(
			release.compatibility === "backward-compatible" ||
				release.compatibility === "migration-required",
		);
		assert.equal(
			release.announce,
			true,
			`${packageName} requires a customer announcement`,
		);
		assert.ok(
			release.publishedAt && Number.isFinite(Date.parse(release.publishedAt)),
		);
		assert.ok(release.summary.trim().length > 20);
		const { family, tag } = sdkReleaseIdentity(release);
		assert.equal(new URL(release.changelogUrl).origin, "https://allauth.co");
		assert.equal(
			release.upgradeUrl,
			family === "react"
				? "https://allauth.co/sdk/quickstart#upgrade"
				: `${sdkRepositoryUrl}/blob/${tag}/packages/${family}/README.md`,
		);
	}
});

test("every immutable public SDK has versioned source, checksum and factual public release notes", async () => {
	const integrity = JSON.parse(
		await readFile(
			new URL("../public/sdk/integrity.json", import.meta.url),
			"utf8",
		),
	) as Record<string, string>;
	await verifyLocalSdkArchives(integrity);
	const index = indexReleases(sdkReleases);
	assert.equal(index.size, Object.keys(integrity).length);
	for (const [archiveName, sha256] of Object.entries(integrity)) {
		const { version, family, tag, packageName } =
			sdkArchiveIdentity(archiveName);
		const release = index.get(archiveName);
		assert.ok(release, `Missing public release notes for ${archiveName}`);
		const identity = sdkReleaseIdentity(release);
		assert.equal(identity.packageName, packageName);
		assert.equal(release.version, version);
		assert.equal(release.id, identity.id);
		assert.equal(release.slug, identity.slug);
		assert.equal(release.sha256, sha256);
		assert.equal(release.downloadUrl, `https://allauth.co/sdk/${archiveName}`);
		const historical =
			family === "react" && sdkVersionsBeforeRepositoryTransfer.test(version);
		const repository = historical
			? "https://github.com/thegarty/allauth-sdk"
			: sdkRepositoryUrl;
		assert.equal(
			release.sourceUrl,
			`${repository}/tree/${tag}/packages/${family}`,
		);
		assert.ok(release.notes.length > 0);
		assert.equal(
			release.changelogUrl,
			`https://allauth.co/releases/${release.slug}`,
		);
		if (release.dateConfidence === "unknown")
			assert.equal(release.publishedAt, null);
	}
});
