import { Link, Text } from "@react-email/components";
import {
	EmailAction,
	EmailLayout,
	emailMutedTextStyle,
	emailTextStyle,
} from "../email/layout";
import type { AnnouncedRelease } from "./releases";
import { sdkReleaseIdentity } from "./releases";

/** Platform update mail contains public release notes and links; no tenant or repository data. */
export function ReleaseNotificationEmail({
	release,
	notificationsUrl,
}: {
	release: AnnouncedRelease;
	notificationsUrl: string;
}) {
	const sdk = release.kind === "sdk" ? sdkReleaseIdentity(release) : null;
	return (
		<EmailLayout
			title={release.title}
			preview={release.summary}
			footer={
				<Text style={emailMutedTextStyle}>
					You receive AllAuth release emails because you manage an AllAuth
					workspace.{" "}
					<Link href={notificationsUrl}>Manage update email preferences</Link>.
				</Text>
			}
		>
			{release.kind === "sdk" && sdk && (
				<Text style={emailTextStyle}>
					{sdk.packageName} {release.version}
					{" · "}
					<Link href={release.upgradeUrl}>
						{sdk.family === "react"
							? "Install and upgrade guide"
							: "Package README"}
					</Link>
				</Text>
			)}
			<Text style={emailTextStyle}>{release.summary}</Text>
			{release.kind === "sdk" &&
			sdk?.family !== "react" &&
			release.compatibility !== "migration-required" ? (
				<Text style={emailTextStyle}>
					To use this package, review its README, pin the versioned download and
					test your app before deploying. AllAuth does not change your
					application dependencies automatically.
				</Text>
			) : release.kind === "sdk" ? (
				<Text style={emailTextStyle}>
					{release.compatibility === "migration-required"
						? "This major SDK upgrade requires application changes. Your installed version keeps working. Follow the upgrade guide, test your app and deploy when ready. AllAuth does not change your application dependencies automatically."
						: "This is a backward-compatible SDK update. Your installed version keeps working. Review the release notes, update your pinned package, and rebuild and deploy your app when ready. AllAuth does not change your application dependencies automatically."}
				</Text>
			) : release.upgradeUrl ? (
				<Text style={emailTextStyle}>
					This platform update includes a self-hosted upgrade. If you operate
					your own instance, follow the{" "}
					<Link href={release.upgradeUrl}>upgrade guide</Link> before switching
					the running service.
				</Text>
			) : (
				<Text style={emailTextStyle}>
					This is an AllAuth platform update. Review the release notes for
					hosted service changes and any optional configuration. This notice
					does not require changing an SDK package unless the release notes
					explicitly say so.
				</Text>
			)}
			<EmailAction url={release.changelogUrl} label="Read release notes" />
			{sdk?.family === "react" && (
				<Text style={emailMutedTextStyle}>
					The dashboard can show a version reported by a recent SDK request.
					Older SDKs may omit this detail. You can receive these notices without
					sharing your application's source code.
				</Text>
			)}
		</EmailLayout>
	);
}
