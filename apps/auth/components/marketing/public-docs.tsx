import Link from "next/link";
import type { ReactNode } from "react";
import type { SdkRelease } from "@/lib/notifications/releases";
import type { PublicRelease } from "@/lib/public-sdk";
import {
	publicReleaseUrl,
	sdkReleaseIdentity,
	sdkReleaseRepositoryUrl,
	verifiedReleaseDate,
} from "@/lib/public-sdk";
import { MarketingFooter } from "./site-footer";
import { MarketingHeader } from "./site-header";
import "./homepage.css";
import "./sdk.css";

/** Server-rendered public SDK pages use the product frame rather than an account session. */
export function PublicDocsFrame({ children }: { children: ReactNode }) {
	return (
		<div className="homepage public-docs">
			<a className="homepage-skip-link" href="#main-content">
				Skip to content
			</a>
			<MarketingHeader />
			<main id="main-content" className="homepage-container public-docs-main">
				{children}
			</main>
			<MarketingFooter />
		</div>
	);
}

export function ReleaseDate({ release }: { release: PublicRelease }) {
	const date = verifiedReleaseDate(release);
	return date ? (
		<time dateTime={date}>
			{new Date(date).toLocaleDateString("en", {
				year: "numeric",
				month: "long",
				day: "numeric",
				timeZone: "UTC",
			})}
		</time>
	) : (
		<span>Original publication date unverified</span>
	);
}

export function ReleaseCompatibility({ release }: { release: PublicRelease }) {
	if (
		release.compatibility === "historical" ||
		release.compatibility === "platform-update"
	)
		return null;
	return (
		<span className="public-docs-compatibility">
			{release.compatibility === "migration-required"
				? "Migration required"
				: "Backward compatible"}
		</span>
	);
}

/** Different SDK packages may share a version number. */
export function releaseLabel(release: PublicRelease) {
	return release.kind === "sdk"
		? `${sdkReleaseIdentity(release).packageName} ${release.version}`
		: "Platform update";
}

/** Link directly to the tagged package and immutable release. */
export function ReleaseLinks({ release }: { release: SdkRelease }) {
	const { family, tag } = sdkReleaseIdentity(release);
	return (
		<div className="public-docs-links">
			<a href={release.downloadUrl}>Download {release.version}</a>
			{family !== "react" && (
				<a href={`${release.sourceUrl.replace("/tree/", "/blob/")}/README.md`}>
					Package README
				</a>
			)}
			<a href={release.sourceUrl}>Source at {tag}</a>
			<a href={`${sdkReleaseRepositoryUrl(release)}/releases/tag/${tag}`}>
				GitHub release
			</a>
		</div>
	);
}

export function ReleaseSummary({ release }: { release: PublicRelease }) {
	return (
		<article id={release.slug} className="public-release-summary">
			<div className="public-release-meta">
				<span className="public-docs-version">{releaseLabel(release)}</span>
				<ReleaseDate release={release} />
				<ReleaseCompatibility release={release} />
			</div>
			<h2>
				<Link href={new URL(publicReleaseUrl(release)).pathname}>
					{release.title}
				</Link>
			</h2>
			<p>{release.summary}</p>
			{release.kind === "sdk" && release.dateConfidence === "unknown" && (
				<p className="public-docs-note">
					Historical notes reconstructed from preserved SDK archives.
				</p>
			)}
			<div className="public-docs-links">
				<Link href={`/releases/${release.slug}`}>Read release notes</Link>
				{release.kind === "sdk" && (
					<>
						<a href={release.downloadUrl}>Download {release.version}</a>
						<a href={release.sourceUrl}>Versioned source</a>
					</>
				)}
			</div>
		</article>
	);
}
