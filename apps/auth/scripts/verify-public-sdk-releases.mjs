import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repository = "https://github.com/allauth-co/allauth-sdk";
const historicalRepository = "https://github.com/thegarty/allauth-sdk";
const sdkDirectory = fileURLToPath(new URL("../public/sdk", import.meta.url));

/** Only known, versioned package archives can enter the release or compatibility checks. */
export function sdkArchiveIdentity(filename) {
	const match =
		/^allauth-(react|js|server)-((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)\.tgz$/.exec(
			filename,
		);
	if (!match || match[2].length > 64)
		throw new Error(`SDK publication: invalid archive filename ${filename}.`);
	const [, family, version] = match;
	return {
		family,
		version,
		filename,
		packageName: `@allauth/${family}`,
		tag: family === "react" ? `v${version}` : `${family}-v${version}`,
	};
}

function retainedArchives(integrity) {
	if (
		!integrity ||
		typeof integrity !== "object" ||
		!Object.keys(integrity).length
	) {
		throw new Error(
			"SDK publication: the retained archive catalog cannot be empty.",
		);
	}
	return Object.entries(integrity).map(([filename, sha256]) => {
		const identity = sdkArchiveIdentity(filename);
		if (typeof sha256 !== "string" || !/^[a-f0-9]{64}$/.test(sha256)) {
			throw new Error(`SDK publication: invalid checksum for ${filename}.`);
		}
		return { ...identity, sha256 };
	});
}

/** Check both directions so removing an archive from integrity.json cannot disable its tests. */
export async function verifyLocalSdkArchives(
	integrity,
	directory = sdkDirectory,
) {
	const archives = retainedArchives(integrity);
	const names = new Set(await readdir(directory));
	for (const name of names) {
		if (name.endsWith(".tgz") && !Object.hasOwn(integrity, name)) {
			throw new Error(
				`SDK publication: retain ${name} and its checksum in the archive catalog.`,
			);
		}
	}
	const sizes = {};
	for (const { filename, sha256 } of archives) {
		if (!names.has(filename))
			throw new Error(`SDK publication: missing local ${filename}.`);
		const archive = await readFile(join(directory, filename));
		if (
			!archive.length ||
			createHash("sha256").update(archive).digest("hex") !== sha256
		) {
			throw new Error(
				`SDK publication: local ${filename} differs from its immutable checksum.`,
			);
		}
		const sidecar = `${filename}.sha256`;
		if (
			names.has(sidecar) &&
			(await readFile(join(directory, sidecar), "utf8")) !==
				`${sha256}  ${filename}\n`
		) {
			throw new Error(
				`SDK publication: local checksum asset differs for ${filename}.`,
			);
		}
		sizes[filename] = archive.length;
	}
	return sizes;
}

/** Check public release metadata before publishing the service's matching release catalog. */
export function verifyPublicSdkReleases(integrity, releases, archiveSizes) {
	if (!Array.isArray(releases))
		throw new Error("SDK publication: invalid GitHub release response.");
	const archives = retainedArchives(integrity);
	const retainedTags = new Set(archives.map(({ tag }) => tag));
	const published = new Map();
	for (const release of releases) {
		if (release?.draft === true) continue;
		const tag = release?.tag_name;
		if (!retainedTags.has(tag))
			throw new Error(
				`SDK publication: retain the already-public ${tag} and its original checksum.`,
			);
		if (published.has(tag))
			throw new Error(`SDK publication: duplicate release ${tag}.`);
		published.set(tag, release);
	}
	for (const { filename, sha256, family, tag } of archives) {
		const release = published.get(tag);
		const repositories =
			family === "react" ? [repository, historicalRepository] : [repository];
		if (
			!release ||
			release.draft !== false ||
			release.prerelease !== false ||
			release.immutable !== true ||
			!repositories.some(
				(source) => release.html_url === `${source}/releases/tag/${tag}`,
			) ||
			typeof release.body !== "string" ||
			!release.body.trim()
		) {
			throw new Error(
				`SDK publication: ${tag} needs public notes and an immutable published release.`,
			);
		}
		const assets = Array.isArray(release.assets) ? release.assets : [];
		const archive = assets.filter((asset) => asset.name === filename);
		const checksums = assets.filter(
			(asset) => asset.name === `${filename}.sha256`,
		);
		const checksum = `${sha256}  ${filename}\n`;
		const checksumDigest = createHash("sha256").update(checksum).digest("hex");
		const archiveSize = archiveSizes?.[filename];
		if (
			assets.filter((asset) => /\.tgz(?:\.sha256)?$/.test(asset.name))
				.length !== 2 ||
			!Number.isSafeInteger(archiveSize) ||
			archiveSize <= 0 ||
			archive.length !== 1 ||
			archive[0].state !== "uploaded" ||
			archive[0].size !== archiveSize ||
			archive[0].digest !== `sha256:${sha256}` ||
			checksums.length !== 1 ||
			checksums[0].state !== "uploaded" ||
			checksums[0].size !== checksum.length ||
			checksums[0].digest !== `sha256:${checksumDigest}`
		) {
			throw new Error(
				`SDK publication: ${tag} needs its exact archive digest and checksum asset.`,
			);
		}
	}
	return archives.length;
}

if (
	process.argv[1] &&
	import.meta.url === pathToFileURL(process.argv[1]).href
) {
	const integrity = JSON.parse(
		await readFile(join(sdkDirectory, "integrity.json"), "utf8"),
	);
	const archiveSizes = await verifyLocalSdkArchives(integrity);
	const releases = [];
	for (let page = 1; page <= 100; page++) {
		const response = await fetch(
			`https://api.github.com/repos/allauth-co/allauth-sdk/releases?per_page=100&page=${page}`,
			{
				headers: {
					Accept: "application/vnd.github+json",
					"X-GitHub-Api-Version": "2026-03-10",
					"User-Agent": "AllAuth-release-verification",
				},
				signal: AbortSignal.timeout(30_000),
			},
		);
		if (!response.ok)
			throw new Error(
				`SDK publication: GitHub verification returned HTTP ${response.status}. Retry before publishing.`,
			);
		const batch = await response.json();
		if (!Array.isArray(batch))
			throw new Error("SDK publication: invalid GitHub release response.");
		releases.push(...batch);
		if (batch.length < 100) break;
		if (page === 100)
			throw new Error("SDK publication: incomplete GitHub release history.");
	}
	console.log(
		`Verified ${verifyPublicSdkReleases(integrity, releases, archiveSizes)} immutable public SDK releases.`,
	);
}
