import Link from "next/link";
import {
	PublicDocsFrame,
	ReleaseCompatibility,
	ReleaseDate,
	ReleaseLinks,
} from "@/components/marketing/public-docs";
import type { SdkRelease } from "@/lib/notifications/releases";
import { sdkReleases } from "@/lib/notifications/releases";
import {
	jsonLd,
	publicSdkMetadata,
	releaseStructuredData,
	sdkReleaseIdentity,
} from "@/lib/public-sdk";
import { sdkRepositoryUrl } from "@/lib/public-site";

// The catalog lists the newest retained release of each package first.
const latest = sdkReleases.filter(
	(release, index) =>
		sdkReleases.findIndex(
			(entry) =>
				sdkReleaseIdentity(entry).family === sdkReleaseIdentity(release).family,
		) === index,
);
const multiplePackages = latest.length > 1;
const packageSections = {
	react: { heading: "latest-sdk", label: "React and Next.js" },
	js: { heading: "latest-sdk-js", label: "Browser JavaScript" },
	server: { heading: "latest-sdk-server", label: "Server TypeScript" },
};

export const metadata = publicSdkMetadata(
	multiplePackages
		? "AllAuth SDK downloads, source and version history"
		: "AllAuth React SDK downloads, source and version history",
	"Install an AllAuth SDK for your application. Explore every retained version, SHA256 checksum, source tag and release note.",
	"/sdk",
);

function PackageDownload({ release }: { release: SdkRelease }) {
	const { family, packageName } = sdkReleaseIdentity(release);
	const { heading } = packageSections[family];
	return (
		<section className="public-docs-section" aria-labelledby={heading}>
			<div className="public-release-meta">
				<span className="public-docs-version">{packageName}</span>
				<ReleaseCompatibility release={release} />
				<ReleaseDate release={release} />
			</div>
			<h2 id={heading}>{release.title}</h2>
			<p>{release.summary}</p>
			<ReleaseLinks release={release} />
			<pre>
				<code>{`pnpm add ${packageName}@${release.downloadUrl}`}</code>
			</pre>
			{family === "react" ? (
				<p>
					Use matching React and React DOM versions and the SDK’s declared
					peers. The <Link href="/sdk/quickstart">quickstart</Link> covers the
					Next.js proxy, components and upgrades.
				</p>
			) : family === "js" ? (
				<p>
					Use this browser client with your own interface and a signed proxy on
					the same origin.
				</p>
			) : (
				<p>
					Use this TypeScript client on a server or worker with Fetch and Web
					Crypto. Keep credentials in server-only modules.
				</p>
			)}
		</section>
	);
}

/** All package versions remain downloadable from their existing immutable same-host URLs. */
export default function SdkPage() {
	return (
		<PublicDocsFrame>
			<header className="public-docs-heading">
				<p className="homepage-eyebrow">ALLAUTH FOR DEVELOPERS</p>
				<h1>
					{multiplePackages ? "AllAuth SDK downloads" : "AllAuth React SDK"}
				</h1>
				<p>
					{multiplePackages
						? "Choose a package for your application. Each version has a source tag, release notes and a checksum."
						: "Native React components for branded sign-in, profiles, security and organisations, connected through your application’s same-origin proxy."}
				</p>
				{multiplePackages && (
					<nav className="public-docs-links" aria-label="SDK packages">
						{latest.map((release) => {
							const { family } = sdkReleaseIdentity(release);
							const { heading, label } = packageSections[family];
							return (
								<a key={family} href={`#${heading}`}>
									{label}
								</a>
							);
						})}
					</nav>
				)}
				<div className="public-docs-links">
					<Link href="/sdk/quickstart">
						{multiplePackages ? "React quickstart" : "Get started"}
					</Link>
					<a href={sdkRepositoryUrl}>Public source repository</a>
					<Link href="/releases">Release history</Link>
				</div>
			</header>
			{latest.map((release) => (
				<PackageDownload key={release.id} release={release} />
			))}
			<section
				className="public-docs-section"
				aria-labelledby="all-sdk-versions"
			>
				<h2 id="all-sdk-versions">All SDK versions</h2>
				<p>
					Each version links to its exact source tag, immutable archive and
					checksum. Historical publication dates stay unverified unless
					supported by release records.
				</p>
				<div className="public-docs-table-wrap">
					<table>
						<caption className="sr-only">
							AllAuth SDK package versions and verified downloads
						</caption>
						<thead>
							<tr>
								<th scope="col">Package and version</th>
								<th scope="col">Release record</th>
								<th scope="col">Download and source</th>
							</tr>
						</thead>
						<tbody>
							{sdkReleases.map((release) => (
								<tr key={release.id}>
									<td>
										<Link href={`/releases/${release.slug}`}>
											<strong>
												{sdkReleaseIdentity(release).packageName}{" "}
												{release.version}
											</strong>
										</Link>
										{release === sdkReleases[0] && (
											<small>Default release</small>
										)}
										{release !== sdkReleases[0] && latest.includes(release) && (
											<small>Latest release</small>
										)}
									</td>
									<td>
										<ReleaseDate release={release} />
										{release.dateConfidence === "unknown" && (
											<small>Reconstructed archive notes</small>
										)}
										{!latest.includes(release) && (
											<ReleaseCompatibility release={release} />
										)}
									</td>
									<td>
										<a href={release.downloadUrl}>Download</a>
										<a href={release.sourceUrl}>Source tag</a>
										<Link href={`/releases/${release.slug}`}>
											Release notes
										</Link>
										<small>
											SHA256 <code>{release.sha256}</code>
										</small>
									</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			</section>
			<section
				className="public-docs-section"
				aria-labelledby="sdk-releases-follow"
			>
				<h2 id="sdk-releases-follow">Follow future releases</h2>
				<p>
					Watch <a href={`${sdkRepositoryUrl}/releases`}>GitHub releases</a>,
					subscribe to the <a href="/releases/feed.xml">RSS feed</a> or{" "}
					<a href="/releases/feed.json">JSON feed</a>, and manage SDK update
					emails in{" "}
					<Link href="/admin/notifications">AllAuth notifications</Link>.
				</p>
			</section>
			{latest.map((release) => (
				<script
					key={release.id}
					type="application/ld+json"
					dangerouslySetInnerHTML={{
						__html: jsonLd(releaseStructuredData(release)),
					}}
				/>
			))}
		</PublicDocsFrame>
	);
}
