// cspell:words organisation authorisation
import type {
	AnnouncedRelease,
	AnnouncedSdkRelease,
	PlatformRelease,
	SdkPackage,
	SdkRelease,
} from "./catalog-types";
import { sdkReleaseHistory } from "./history";

export type {
	AnnouncedPlatformRelease,
	AnnouncedRelease,
	AnnouncedSdkRelease,
	HistoricalPlatformRelease,
	HistoricalSdkRelease,
	PlatformRelease,
	ReleaseProvenance,
	SdkPackage,
	SdkRelease,
} from "./catalog-types";

const sdkPackages = {
	"@allauth/react": { family: "react", label: "React", runtime: "React" },
	"@allauth/js": { family: "js", label: "JavaScript", runtime: "Browser" },
	"@allauth/server": {
		family: "server",
		label: "Server",
		runtime: "JavaScript server",
	},
} as const satisfies Record<
	SdkPackage,
	{ family: string; label: string; runtime: string }
>;

/** Keep React URLs and inbox IDs stable while distinguishing equal versions of different SDKs. */
export function sdkReleaseIdentity({
	package: packageName = "@allauth/react",
	version,
}: Pick<SdkRelease, "package" | "version">) {
	if (
		typeof packageName !== "string" ||
		!Object.hasOwn(sdkPackages, packageName)
	)
		throw new Error("Unknown SDK package.");
	if (!normalizedSdkVersion(version)) throw new Error("Invalid SDK version.");
	const details = sdkPackages[packageName];
	const prefix = details.family === "react" ? "" : `${details.family}-`;
	const id = `sdk-${prefix}${version}`;
	return {
		...details,
		packageName,
		id,
		slug: id.replaceAll(".", "-"),
		tag: `${prefix}v${version}`,
		filename: `allauth-${details.family}-${version}.tgz`,
	};
}

/** The default React release stays first. Each package's retained history follows its latest release. */
export const sdkReleases: readonly [
	AnnouncedSdkRelease & { package?: "@allauth/react" },
	...SdkRelease[],
] = [
	{
		kind: "sdk",
		package: "@allauth/react",
		id: "sdk-2.3.0",
		slug: "sdk-2-3-0",
		version: "2.3.0",
		title: "AllAuth React SDK 2.3.0 (@allauth/react)",
		summary:
			"React and Next.js add pending sign-in steps, verified email management, device controls and optional Spanish authentication forms.",
		notes: [
			"Handle required password changes, authenticator setup, organisation selection and optional SMS verification before opening protected pages. Phone registration requires separate proof of the number and email address.",
			"Use the profile and trusted-device controls with a matching service. Use organization.forTab to keep the selected organisation local to one page. English remains the default and sign-in forms support Spanish or custom labels.",
			"Upgrade the Next.js proxy alongside the browser package. Session sharing across registered HTTPS origins is opt-in and requires the same project secret on trusted servers. Earlier packages remain available.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/v2.3.0/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable v2.3.0 release on 2026-12-12T10:54:17Z from be59800f4768b6431b2f733abe9a10316e7ae0f7. The tagged source, archive and checksum were verified together.",
				files: [
					"client-core.ts",
					"next.ts",
					"react.tsx",
					"proxy-transport.ts",
					"branding.ts",
					"tenant-billing-panel.tsx",
				],
			},
		],
		sha256: "9b5799cc73ffb0f10cbb3226a15ab0f2693f02fe064cd2822bb1dcbe6357898d",
		upgradeUrl: "https://allauth.co/sdk/quickstart#upgrade",
		changelogUrl: "https://allauth.co/releases/sdk-2-3-0",
		downloadUrl: "https://allauth.co/sdk/allauth-react-2.3.0.tgz",
		announce: true,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:54:17Z",
	},
	{
		kind: "sdk",
		package: "@allauth/js",
		id: "sdk-js-1.2.0",
		slug: "sdk-js-1-2-0",
		version: "1.2.0",
		title: "AllAuth JavaScript SDK 1.2.0 (@allauth/js)",
		summary:
			"Framework-independent clients can complete pending sign-in steps, verify contact addresses and manage trusted devices.",
		notes: [
			"Use sessionTasks to check what is outstanding before rendering authenticated content. Support phone registration and the separate SMS challenge only when enabled by the project.",
			"Use organization.forTab for explicit membership reads without changing the shared session. Check permissions for each resource on your server.",
			"Install this archive, rebuild and upgrade the same-origin proxy to the corresponding server or Next.js release. Existing browser methods remain available.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/js-v1.2.0/packages/js",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable js-v1.2.0 release on 2026-12-12T10:54:19Z from be59800f4768b6431b2f733abe9a10316e7ae0f7. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-js/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "694509c44375c89855c8e59c5e1f71ee37e16c72e930355a90c27d3ed5a98ab0",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/js-v1.2.0/packages/js/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-js-1-2-0",
		downloadUrl: "https://allauth.co/sdk/allauth-js-1.2.0.tgz",
		announce: true,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:54:19Z",
	},
	{
		kind: "sdk",
		package: "@allauth/server",
		id: "sdk-server-1.2.0",
		slug: "sdk-server-1-2-0",
		version: "1.2.0",
		title: "AllAuth Server SDK 1.2.0 (@allauth/server)",
		summary:
			"The server TypeScript SDK adds user grant checks for MCP servers and optional session sharing between trusted applications.",
		notes: [
			"Use createAllAuthMcpResource with a pre-registered OAuth client and a linked HTTPS resource. Serve discovery and verify user access on every protected call. The helper does not host the MCP transport.",
			"Use the satellite option on the primary and receiving proxies for one project. A browser-bound, short-lived transfer code carries a signed-in user to a second origin. Revocation invalidates the shared session.",
			"Rebuild after installing this archive. The proxy also supports new sign-in tasks, phone registration, profile email and device management routes. Keep credentials on the server.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/server-v1.2.0/packages/server",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable server-v1.2.0 release on 2026-12-12T10:54:22Z from be59800f4768b6431b2f733abe9a10316e7ae0f7. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-server/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "3d9ae5fd9103fc2f8954faf3e0443dcfb5f31a573a709669bb1a7d044011cb5a",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/server-v1.2.0/packages/server/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-server-1-2-0",
		downloadUrl: "https://allauth.co/sdk/allauth-server-1.2.0.tgz",
		announce: true,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:54:22Z",
	},
	{
		kind: "sdk",
		package: "@allauth/react",
		id: "sdk-2.2.0",
		slug: "sdk-2-2-0",
		version: "2.2.0",
		title: "AllAuth React SDK 2.2.0 (@allauth/react)",
		summary:
			"React and Next.js applications can present registration controls, switch signed-in accounts and review project access from a matching signed proxy.",
		notes: [
			"Use the SignUp form for waitlist requests and versioned terms. AccountSwitcher lets a user move between verified accounts already signed in on the same browser.",
			"Use the client to review agent tasks, respond to verified-domain invitations, manage organisation keys and request a configured token template. The billing panel shows trial and seat coverage when available.",
			"Upgrade the client and Next.js proxy together, then rebuild. Use a service with the corresponding features enabled. Existing adapters and pinned versions remain available.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/v2.2.0/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable v2.2.0 release on 2026-12-12T10:16:01Z from a4d3ac4dc71acc2e50da7a5162cb081928f818df. The tagged source, archive and checksum were verified together.",
				files: [
					"client-core.ts",
					"next.ts",
					"react.tsx",
					"proxy-transport.ts",
					"branding.ts",
					"tenant-billing-panel.tsx",
				],
			},
		],
		sha256: "fa7c817e2eaa2fd2a6eedd473304a7f7ae3b336723a69b1672a4f38a849c4c08",
		upgradeUrl: "https://allauth.co/sdk/quickstart#upgrade",
		changelogUrl: "https://allauth.co/releases/sdk-2-2-0",
		downloadUrl: "https://allauth.co/sdk/allauth-react-2.2.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:16:01Z",
	},
	{
		kind: "sdk",
		package: "@allauth/js",
		id: "sdk-js-1.1.0",
		slug: "sdk-js-1-1-0",
		version: "1.1.0",
		title: "AllAuth JavaScript SDK 1.1.0 (@allauth/js)",
		summary:
			"Browser JavaScript applications can handle registration policies, account switching, agent consent and organisation access with a matching same-origin proxy.",
		notes: [
			"Use registration and deviceAccounts for custom browser flows. Refresh account-specific data after switching.",
			"Review task permissions explicitly, discover domain offers, manage organisation keys or request a configured template token. Treat billing information in the browser as display data.",
			"Install the new archive, rebuild and upgrade the signed proxy to the matching server or React adapter. Existing methods are retained.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/js-v1.1.0/packages/js",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable js-v1.1.0 release on 2026-12-12T10:16:00Z from a4d3ac4dc71acc2e50da7a5162cb081928f818df. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-js/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "05e0495e44aac8fc6c1e25dac3adc79ac7bbe0ce44ce4193f483c7cf18a663bb",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/js-v1.1.0/packages/js/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-js-1-1-0",
		downloadUrl: "https://allauth.co/sdk/allauth-js-1.1.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:16:00Z",
	},
	{
		kind: "sdk",
		package: "@allauth/server",
		id: "sdk-server-1.1.0",
		slug: "sdk-server-1-1-0",
		version: "1.1.0",
		title: "AllAuth Server SDK 1.1.0 (@allauth/server)",
		summary:
			"The server TypeScript SDK adds machine authentication and signed subscription checks alongside the existing project session and permission APIs.",
		notes: [
			"Use the issuing machine to mint short-lived tokens. Verify the expected audience and required scopes with the receiving machine. Organisation keys also require an explicit organisation ID.",
			"Keep billing and machine credentials separate. Use billing.guard for subscription requirements. Sending metered usage or seat changes can affect customer charges.",
			"Install the archive and rebuild. New methods and signed browser routes need the corresponding service release. Existing session, directory and webhook methods are retained.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/server-v1.1.0/packages/server",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable server-v1.1.0 release on 2026-12-12T10:16:09Z from a4d3ac4dc71acc2e50da7a5162cb081928f818df. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-server/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "c39624411dcd4b12c71d46d5746e6b07776a100d9329e8585c9bd186cf0301b2",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/server-v1.1.0/packages/server/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-server-1-1-0",
		downloadUrl: "https://allauth.co/sdk/allauth-server-1.1.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T10:16:09Z",
	},
	{
		kind: "sdk",
		package: "@allauth/react",
		id: "sdk-2.1.0",
		slug: "sdk-2-1-0",
		version: "2.1.0",
		title: "AllAuth React SDK 2.1.0 (@allauth/react)",
		summary:
			"React and Next.js apps can offer more sign-in options, share session and organisation state across components and display customer billing controls.",
		notes: [
			"Enable usernames, email codes, magic links, SMS sign-in for enrolled users, popup sign-in and enterprise OpenID Connect as needed. SAML continues through the hosted flow.",
			"Use the new hooks to display memberships and permissions. The server remains responsible for access decisions. The Next.js proxy keeps the existing signed request format.",
			"Registration can request a Turnstile challenge. Phone enrolment and customer billing require matching service settings and provider configuration.",
			"To upgrade from 2.0, replace the pinned archive and rebuild. Existing imports work unchanged. Applications on 1.x should first follow the v2 UI migration guide.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/v2.1.0/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable v2.1.0 release on 2026-12-12T09:34:48Z from 938651b38f78e4f784a0f62fd1280961047dc01c. The tagged source, archive and checksum were verified together.",
				files: [
					"client-core.ts",
					"next.ts",
					"react.tsx",
					"proxy-transport.ts",
					"phone.tsx",
					"tenant-billing-panel.tsx",
				],
			},
		],
		sha256: "e9cea0cf705fac998d5e01781d5e0aadd4969fda671f030715b0386e5de3dd3d",
		upgradeUrl: "https://allauth.co/sdk/quickstart#upgrade",
		changelogUrl: "https://allauth.co/releases/sdk-2-1-0",
		downloadUrl: "https://allauth.co/sdk/allauth-react-2.1.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T09:34:48Z",
	},
	{
		kind: "sdk",
		package: "@allauth/js",
		id: "sdk-js-1.0.0",
		slug: "sdk-js-1-0-0",
		version: "1.0.0",
		title: "AllAuth JavaScript SDK 1.0.0 (@allauth/js)",
		summary:
			"Browser applications can use AllAuth sessions, sign-in and organisation features without a React dependency.",
		notes: [
			"Install the archive and use createAllAuthClient with a same-origin proxy. Subscribe to session changes or read the current session on demand.",
			"Use email, passkey or enabled provider flows and continue multi-factor challenges before showing protected data.",
			"Keep credentials and access decisions on your server. The existing Next.js adapter and the new Fetch proxy both support the browser client.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/js-v1.0.0/packages/js",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable js-v1.0.0 release on 2026-12-12T09:34:39Z from 938651b38f78e4f784a0f62fd1280961047dc01c. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-js/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "2e0e2df9558667f3457c55907c9813806418ac9ef4c5c6655495ac9eb37845f5",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/js-v1.0.0/packages/js/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-js-1-0-0",
		downloadUrl: "https://allauth.co/sdk/allauth-js-1.0.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T09:34:39Z",
	},
	{
		kind: "sdk",
		package: "@allauth/server",
		id: "sdk-server-1.0.0",
		slug: "sdk-server-1-0-0",
		version: "1.0.0",
		title: "AllAuth Server SDK 1.0.0 (@allauth/server)",
		summary:
			"The first AllAuth server TypeScript SDK provides a signed Fetch proxy, live session checks and organisation permission checks.",
		notes: [
			"Install the archive in a server or worker with Fetch and Web Crypto. Mount createAllAuthProxy at the application’s same-origin auth route.",
			"Use createAllAuthServer to check access, query the directory, manage application-owned organisations and verify webhook signatures.",
			"Supply only the credentials required for each operation and keep them server-side. Existing Next.js applications can continue using their current adapter.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/server-v1.0.0/packages/server",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable server-v1.0.0 release on 2026-12-12T09:34:50Z from 938651b38f78e4f784a0f62fd1280961047dc01c. The tagged source, archive and checksum were verified together.",
				files: ["src/sdk-server/index.ts", "dist/index.js", "dist/index.d.ts"],
			},
		],
		sha256: "6db783e6574d6539eecba01e2967782e91b6a8111457b7c2ec64ca687358d392",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-sdk/blob/server-v1.0.0/packages/server/README.md",
		changelogUrl: "https://allauth.co/releases/sdk-server-1-0-0",
		downloadUrl: "https://allauth.co/sdk/allauth-server-1.0.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-12-12T09:34:50Z",
	},
	{
		kind: "sdk",
		id: "sdk-2.0.0",
		slug: "sdk-2-0-0",
		version: "2.0.0",
		title: "AllAuth React SDK 2.0.0",
		summary:
			"The AllAuth React SDK now provides its own authentication client and components. It continues to use the existing signed proxy and authentication service.",
		notes: [
			"Existing portable components keep their import paths and same-origin proxy configuration.",
			"Replace the v1 registry provider with the first-party AllAuthProvider and components. Custom forms should use the documented AllAuth client methods.",
			"The optional passkey sign-in button uses existing credentials and keeps the native MFA continuation.",
			"Upgrade when your application is ready. The v1 archives remain available and this SDK release requires no platform database migration.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/v2.0.0/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"GitHub published the immutable SDK v2.0.0 release on 2026-11-12T03:18:10Z from source 6bb0264f6c239270704b4ec828a6285325e6b0e8. The published archive and checksum match the reviewed package and tagged source.",
				files: [
					"client.ts",
					"client-passkeys.ts",
					"client-query.ts",
					"next.ts",
					"react.tsx",
					"ui.tsx",
					"UI_UPGRADE.md",
				],
			},
		],
		sha256: "53618c4834c622ec489435ae80f0dc113f415600894edd86db38660075f2a4da",
		upgradeUrl: "https://allauth.co/sdk/quickstart#upgrade",
		changelogUrl: "https://allauth.co/releases/sdk-2-0-0",
		downloadUrl: "https://allauth.co/sdk/allauth-react-2.0.0.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "migration-required",
		publishedAt: "2026-11-12T03:18:10Z",
	},
	{
		kind: "sdk",
		id: "sdk-1.4.7",
		slug: "sdk-1-4-7",
		version: "1.4.7",
		title:
			"AllAuth React SDK 1.4.7 fixes the compact organization switcher chevron",
		summary:
			"Aligns the dropdown chevron in the native compact organization switcher across fonts and narrow headers. This backward-compatible patch updates the appearance of the existing control.",
		notes: [
			"The compact OrganizationSwitcher uses a fixed-size chevron aligned with the organization label and avatar. It stays visible when long names truncate.",
			"To get the fix, update the pinned @allauth/react dependency to 1.4.7 and rebuild your application. Existing component props, menu behavior, accessibility labels, and authentication configuration continue to work.",
		],
		sourceUrl:
			"https://github.com/allauth-co/allauth-sdk/tree/v1.4.7/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"Immutable GitHub release v1.4.7 was published at 2026-11-12T01:29:11Z from SDK-only source 001bdfd779d53935e559f35355873ed8ac96c0b6. The public archive and SHA-256 assets match the versioned package.",
				files: ["header.tsx", "header.css"],
			},
		],
		sha256: "341f8c6441f8e3edd7dbeb31ff4466247a177ed60c24b56c9f62c526cdc39e01",
		upgradeUrl: "https://allauth.co/sdk/quickstart",
		changelogUrl: "https://allauth.co/releases/sdk-1-4-7",
		downloadUrl: "https://allauth.co/sdk/allauth-react-1.4.7.tgz",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-11-12T01:29:11Z",
	},
	{
		title: "AllAuth React SDK 1.4.6: in-app two-factor verification",
		summary:
			"Applications can explicitly display the shared AllAuth authenticator or backup-code challenge inside their own sign-in screen. AllAuth continues to verify the factor and resume native OAuth; existing integrations retain hosted verification unless they upgrade and opt in.",
		notes: [
			'Enable brokerTwoFactor: { signInUrl: "/sign-in" } on the standard Next.js /api/allauth proxy after the public local sign-in page renders the matching portable SDK SignIn component. The matching AllAuth service must be deployed; older services keep hosted MFA.',
			"Expiring handoffs are bound to the registered application, exact origin and initiating browser. Central session cookies stay on AllAuth, and native single-use challenges, attempt limits, lockout, rate limiting, OAuth state and PKCE remain authoritative.",
			"After verification, a short browser redirect restores the AllAuth session and resumes native OAuth. Required consent may still display its hosted screen. Authenticator and backup codes are supported; custom proxy base paths and the optional Better Auth UI registry wrapper retain hosted MFA.",
			"Existing application-account MFA, direct providers, cookies and signed requests remain compatible. Customer upgrades are explicit, every previous archive is retained unchanged, and no database migration is required.",
		],
		sourceUrl:
			"https://github.com/thegarty/allauth-sdk/tree/v1.4.6/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"Immutable GitHub release v1.4.6 was published at 2026-11-06T21:30:55Z from SDK-only source 53081928e161e41cf88704303f3aa879b32b720d. Its exact archive and checksum asset digests match the reviewed candidate; the release workflow passed all 19 archive/tag checks, 18 public regressions, source scanning and strict typechecking before publication. Matching platform deployment and production browser acceptance are recorded separately.",
				files: [
					"broker-two-factor-server.ts",
					"next.ts",
					"react.tsx",
					"README.md",
				],
			},
		],
		sha256: "3e19d53f8fd90267b525412cdbeebe9182180608d8621777b81b6dfc6d1e69b5",
		upgradeUrl: "https://allauth.co/sdk/quickstart",
		changelogUrl: "https://allauth.co/releases/sdk-1-4-6",
		downloadUrl: "https://allauth.co/sdk/allauth-react-1.4.6.tgz",
		version: "1.4.6",
		kind: "sdk",
		id: "sdk-1.4.6",
		slug: "sdk-1-4-6",
		announce: false,
		dateConfidence: "known",
		compatibility: "backward-compatible",
		publishedAt: "2026-11-06T21:30:55Z",
	},
	{
		kind: "sdk",
		id: "sdk-1.4.5",
		slug: "sdk-1-4-5",
		announce: false,
		dateConfidence: "known",
		version: "1.4.5",
		title: "AllAuth React SDK 1.4.5: isolated application support",
		summary:
			"Opt-in application-initiated support can run on a separate application hostname while ordinary administrator tabs retain their sign-in. The proxy preserves safe native actor/session context and validates the exact application return destination. Existing console support, cookies, signed transport and sign-in remain compatible.",
		notes: [
			"Add the exact applicationReturnUrl to the support proxy options when enabling application-initiated support on an isolated hostname. The matching service must explicitly enable delegation and register the separate callback.",
			"Safe actor kind/session, application audit ID and context are preserved through support status. Native session credentials remain in HttpOnly cookies, and support cleanup returns only the configured main-app administrator destination.",
			"The host must enforce its own current administrator/context checks on business and native proxy requests, block ordinary auth/admin flows on the support hostname and restrict native writes there to support-stop. Existing integrations remain disabled until explicitly configured; no customer upgrade or credential change is automatic.",
		],
		sourceUrl:
			"https://github.com/thegarty/allauth-sdk/tree/v1.4.5/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"Immutable public SDK source/tag v1.4.5 and exact archive/checksum assets were verified on GitHub. Local isolated-origin native support, SDK source/archive parity, retained-client transport and Vite-style ES2020 consumer typechecks passed before publication. Matching service rollout is recorded separately.",
				files: ["support-server.ts", "support-banner.tsx", "README.md"],
			},
		],
		publishedAt: "2026-11-06T01:54:54Z",
		compatibility: "historical",
		upgradeUrl: "https://allauth.co/sdk/quickstart",
		changelogUrl: "https://allauth.co/releases/sdk-1-4-5",
		downloadUrl: "https://allauth.co/sdk/allauth-react-1.4.5.tgz",
		sha256: "63c5fc7cdf264f92f065d800ef0b6ea53650ccb5f5d3232ac1ff6633d6e5c397",
	},
	{
		kind: "sdk",
		id: "sdk-1.4.4",
		slug: "sdk-1-4-4",
		announce: false,
		dateConfidence: "known",
		version: "1.4.4",
		title: "AllAuth React SDK 1.4.4 is available",
		summary:
			"The Next.js application proxy now forwards Retry-After from AllAuth so applications can honor a temporary session-check rate refusal. HTTP status, JSON error codes and cookie headers remain intact. Existing integrations receive the service-side session-check resilience fix without an SDK upgrade; update your pinned package and rebuild to forward the response header to browsers.",
		notes: [
			"The Next.js proxy forwards Retry-After unchanged for both JSON and streamed responses, including numeric delays and HTTP dates.",
			"HTTP 429 status, the service's stable error code, separate Set-Cookie headers and existing request-signature behavior remain compatible.",
			"No automatic retries, customer dependency upgrades, credential changes or completed session-result caching are introduced. Existing SDK versions continue to authenticate with the updated service.",
		],
		sourceUrl:
			"https://github.com/thegarty/allauth-sdk/tree/v1.4.4/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"Failing-first proxy regressions cover numeric and HTTP-date Retry-After values, JSON and streamed HTTP 429 replies, cookies and credential-header boundaries. Focused SDK and archived-client compatibility checks passed before publication.",
				files: ["next.ts", "README.md"],
			},
		],
		publishedAt: "2026-10-30T02:55:59Z",
		compatibility: "historical",
		upgradeUrl: "https://allauth.co/sdk/quickstart",
		changelogUrl: "https://allauth.co/releases/sdk-1-4-4",
		downloadUrl: "https://allauth.co/sdk/allauth-react-1.4.4.tgz",
		sha256: "bf3896199f789253fbaf0acb6a8c7f8975912bf8bec1118c54668c67ac9896ee",
	},
	{
		kind: "sdk",
		id: "sdk-1.4.3",
		slug: "sdk-1-4-3",
		announce: false,
		dateConfidence: "known",
		version: "1.4.3",
		title: "AllAuth React SDK 1.4.3 is available",
		summary:
			"Organisation permission and slug checks no longer reload the active organisation. The organisation manager verifies fully granted permissions in one request, reducing delays and request-limit errors. Existing APIs, sign-in flows and organisation permissions remain compatible. Upgrade your pinned SDK package and rebuild your application when convenient.",
		notes: [
			"Read-only organisation permission and slug checks no longer invalidate active organisation hooks.",
			"Organisation managers with all required permissions use one combined native permission check; delegated permissions retain individual verification.",
			"Optional SDK-version reports support advisory dashboard update notices without requiring access to customer source code.",
		],
		sourceUrl:
			"https://github.com/thegarty/allauth-sdk/tree/v1.4.3/packages/react",
		provenance: [
			{
				kind: "release",
				details:
					"Verified request-budget regression tests, package parity and the immutable 1.4.3 archive support this announcement.",
				files: [
					"client.ts",
					"organization-profile.tsx",
					"next.ts",
					"README.md",
				],
			},
		],
		publishedAt: "2026-10-30T01:14:16Z",
		compatibility: "historical",
		upgradeUrl: "https://allauth.co/sdk/quickstart",
		changelogUrl: "https://allauth.co/releases/sdk-1-4-3",
		downloadUrl: "https://allauth.co/sdk/allauth-react-1.4.3.tgz",
		sha256: "1945650e97e2ad364e7be36f87d276c58544c3ed2e589ce187aa7a4489c96178",
	},
	...sdkReleaseHistory,
];

/** New platform announcements and retained public history share permanent release pages. */
export const platformReleases: readonly PlatformRelease[] = [
	{
		kind: "platform",
		id: "platform-session-security-2026-12-12",
		slug: "platform-session-security-2026-12-12",
		title: "Sign-in tasks, trusted devices and workspace reports",
		summary:
			"Applications can require additional sign-in steps, verify another contact address and share a session across trusted sites. Workspace managers can review sign-in attempts and share redacted reports.",
		notes: [
			"Use React and Next.js 2.3.0 or the JavaScript and server clients at 1.2.0 before enabling pending sign-in tasks. Test phone registration, SMS verification, authenticator setup and organisation selection in Development. Phone registration also verifies the email address.",
			"Users can manage trusted devices and verify additional contact addresses. A secondary address does not become a sign-in method. Sharing a session across sites requires registered HTTPS origins and a signed-in primary account.",
			"Check launch settings, configure GitLab or Twitch sign-in, limit registration by trusted network or country and send invitation or waitlist emails on request. Organisation owners can start DNS verification independently of enterprise sign-in. A manager must approve enrollment.",
			"Review recorded sign-in attempts and retention by week. Share aggregate analytics or redacted audit events per environment. Forward redacted events through a signed webhook. Older events can lack a shared attempt ID.",
			"Machine tokens can use a dedicated signing key through the HTTP API. Offline verification can take up to 60 seconds to reflect revocation. Opaque tokens remain the default. User templates can copy selected claims to application fields.",
			"Stripe reporting can track subscription receipts and refunds by currency. Included seats, plan limits and invoice previews are available only in Development. Confirm any quantity changes in Stripe.",
			"Self-hosted operators should back up PostgreSQL and rehearse the supplied migrations from 040 through 051. Allow time for email reservation backfill. Upgrade every replica before enabling controls. Resolve pending tasks and reset requirements and review the downgrade guide before rolling back.",
		],
		publishedAt: "2026-12-12T11:16:49Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl:
			"https://allauth.co/releases/platform-session-security-2026-12-12",
		sourceUrl:
			"https://github.com/allauth-co/allauth-platform/tree/9066334b763619fd6e4282b9be06b182cdbfd2f4",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-platform/blob/9066334b763619fd6e4282b9be06b182cdbfd2f4/docs/SELF_HOSTING.md",
		announce: true,
		provenance: [
			{
				kind: "release",
				details:
					"The feature branch was published at 9066334b763619fd6e4282b9be06b182cdbfd2f4 on 2026-12-12T11:16:49Z. The linked guides describe project settings, supported clients and provider limits.",
				files: [
					"docs/content/docs/integrations/allauth-session-tasks.mdx",
					"docs/content/docs/integrations/allauth-account-security.mdx",
					"docs/content/docs/integrations/allauth-phone-verification.mdx",
					"docs/content/docs/integrations/allauth-profile-emails.mdx",
					"docs/content/docs/integrations/allauth-session-domains.mdx",
					"docs/content/docs/integrations/allauth-registration.mdx",
					"docs/content/docs/integrations/allauth-organization-enrollment.mdx",
					"docs/content/docs/integrations/allauth-authentication-analytics.mdx",
					"docs/content/docs/integrations/allauth-operator-reports.mdx",
					"docs/content/docs/integrations/allauth-machine-identities.mdx",
					"docs/content/docs/integrations/allauth-jwt-templates.mdx",
					"docs/content/docs/integrations/allauth-tenant-billing.mdx",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-account-access-2026-12-12",
		slug: "platform-account-access-2026-12-12",
		title: "Registration controls, machine identities and agent approvals",
		summary:
			"Manage who can register, switch accounts on a shared device and review organisation access. Applications can issue scoped machine tokens, request one-time agent approvals and check subscription features.",
		notes: [
			"Use Registration to review waitlist requests, share invitations, limit registration by email or domain and collect acceptance of versioned terms. Configure lockout and session limits separately for each environment.",
			"Account holders can switch between signed-in accounts and remove a session from a device. Organisation managers can review membership requests and set up verified domain offers. Directory and application restrictions still apply.",
			"Define machine identities and audience grants in the intended project. Use a dedicated JWT template for scoped claims. For agent tasks, review the purpose and approve only the requested reads. Each approved read is valid once for up to five minutes.",
			"Billing plans can include features, Stripe trials and licensed seats. An abandoned first checkout can consume the trial offer. Adjust the purchased quantity with your provider and check the reconciled seat count before granting access.",
			"Install React 2.2.0 with its Next.js adapter, or use the JavaScript and server TypeScript clients at 1.1.0. Earlier packages remain available. Use a development environment to test new policies before enabling them in production.",
			"Self-hosted operators should back up PostgreSQL, apply migrations 033 through 039 and update all replicas before enabling new features. Before a downgrade, retire task-only agents and allow issued tokens to expire. Older writers cannot enforce task restrictions.",
		],
		publishedAt: "2026-12-12T10:18:14Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl:
			"https://allauth.co/releases/platform-account-access-2026-12-12",
		sourceUrl:
			"https://github.com/allauth-co/allauth-platform/tree/0784bc66579cd415f22f06e019ca8b1b63840180",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-platform/blob/0784bc66579cd415f22f06e019ca8b1b63840180/docs/SELF_HOSTING.md",
		announce: true,
		provenance: [
			{
				kind: "release",
				details:
					"The feature branch was published at 0784bc66579cd415f22f06e019ca8b1b63840180 on 2026-12-12T10:18:14Z. The guides describe the service controls, migration requirements and provider limitations.",
				files: [
					"docs/content/docs/integrations/allauth-registration.mdx",
					"docs/content/docs/integrations/allauth-account-security.mdx",
					"docs/content/docs/integrations/allauth-machine-identities.mdx",
					"docs/content/docs/integrations/allauth-agent-tasks.mdx",
					"docs/content/docs/integrations/allauth-tenant-billing.mdx",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-auth-and-billing-2026-12-12",
		slug: "platform-auth-and-billing-2026-12-12",
		title: "More sign-in options, managed organisations and customer billing",
		summary:
			"AllAuth now supports SMS sign-in for enrolled accounts, registration challenges, popup sign-in and managed OpenID Connect. Applications can also manage organisation membership and offer customer subscriptions.",
		notes: [
			"Workspace managers can configure services separately for Development and Production. SMS and bot checks need provider configuration and an operator budget on hosted deployments. Existing sign-in methods stay available.",
			"Applications can create managed organisations, invite members and choose whether verified accounts may join. Server credentials must remain scoped to the intended application environment.",
			"Connect a supported billing provider to offer checkout and customer portals for individuals and organisations. Each environment keeps its own configuration. Test checkout and cancellation in a sandbox first.",
			"Existing SDK versions remain available. Install React 2.1.0 for the new controls, or pair the JavaScript browser client with the server TypeScript SDK. Rebuild your application after upgrading.",
			"Self-hosted operators should back up PostgreSQL and rehearse migrations 026 through 032 before rolling out the new image. Keep the same signing and encryption keys.",
		],
		publishedAt: "2026-12-12T09:37:38Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl:
			"https://allauth.co/releases/platform-auth-and-billing-2026-12-12",
		sourceUrl:
			"https://github.com/allauth-co/allauth-platform/tree/5f86738d46d40da04fb003cce5fdc6d30c64ee61",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-platform/blob/5f86738d46d40da04fb003cce5fdc6d30c64ee61/docs/SELF_HOSTING.md",
		announce: true,
		provenance: [
			{
				kind: "release",
				details:
					"The feature source was published at 5f86738d46d40da04fb003cce5fdc6d30c64ee61 on 2026-12-12T09:37:38Z. The installation guide describes provider settings and migration requirements. Provider availability depends on each environment.",
				files: [
					"docs/SELF_HOSTING.md",
					"docs/content/docs/integrations/allauth-managed-services.mdx",
					"docs/content/docs/integrations/allauth-tenant-billing.mdx",
					"docs/content/docs/integrations/allauth-managed-organizations.mdx",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-native-auth-2026-12-01",
		slug: "platform-native-auth-2026-12-01",
		title: "AllAuth now runs its own authentication engine",
		summary:
			"AllAuth handles sign-in, sessions and token issuance for the platform and its applications. Hosted applications keep their installed SDK and sign-in URLs. Existing self-hosted installations need a database readiness check before switching images.",
		notes: [
			"The AllAuth engine replaces Better Auth in the running service. It reads existing accounts, password hashes, MFA enrollments, passkeys, sessions and OAuth grants from the same PostgreSQL tables and uses the existing signing and encryption keys.",
			"Hosted application owners can keep their registered redirect URLs, SDK version and session cookies. The change covers password, email and configured provider sign-in, organization access, SCIM provisioning and OAuth token refresh.",
			"Self-hosted operators upgrading an existing installation should rehearse on an isolated restore and retain the previous image and configuration. Follow the linked guide to inventory the platform and project writers, check readiness and switch each remaining writer at its recorded revision before restoring traffic.",
			"After the switch, run node scripts/auth-engine-inventory.mjs --require-allauth-writers inside the auth container, confirm the health endpoint reports ok and exercise a configured sign-in and an existing session. Fresh installations select the AllAuth writer during migration.",
		],
		publishedAt: "2026-12-01T11:19:36Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl: "https://allauth.co/releases/platform-native-auth-2026-12-01",
		sourceUrl:
			"https://github.com/allauth-co/allauth-platform/tree/platform-native-auth-2026-12-01",
		upgradeUrl:
			"https://github.com/allauth-co/allauth-platform/blob/platform-native-auth-2026-12-01/docs/SELF_HOSTING.md#upgrading-an-installation-that-still-uses-the-previous-authentication-writer",
		announce: true,
		provenance: [
			{
				kind: "release",
				details:
					"The release checks exercise the first-party HTTP handlers on a disposable PostgreSQL database, including MFA, passkeys, OAuth code exchange and refresh, account recovery and SCIM provisioning. Compatibility tests compare the registered routes and exercise credentials and sessions created before the switch.",
				files: [
					"apps/auth/scripts/auth-check.ts",
					"apps/auth/lib/platform-issuer-device-routing.pg.test.ts",
					"docs/SELF_HOSTING.md",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-commercial-preview-2026-11-11",
		slug: "platform-commercial-preview-2026-11-11",
		title: "Commercial plans and self-hosting preview",
		summary:
			"Workspace billing infrastructure, clear Free and Pro plans, competitor comparisons and a complete self-hosting pathway are prepared. Hosted checkout and new plan limits remain disabled until live Stripe activation and tax setup are verified.",
		notes: [
			"The planned Pro offer is US$9.99 per workspace per month plus applicable tax, covering its applications and environments. It removes AllAuth attribution and includes unlimited customer-organisation members and support impersonations under fair use. Free includes 20 members per customer organisation and five monthly impersonations shared across the workspace in UTC.",
			"This preview does not start charging existing workspaces or activate Free limits. Launch requires an explicit operator rollout after live payment readiness. Existing memberships and ordinary sessions are preserved on downgrade; cancellation retains Pro through the paid period and failed renewals receive one seven-day recovery window.",
			"Billing uses server-owned Stripe Checkout and Customer Portal sessions, signature-verified durable webhook processing, payment-confirmed local entitlements and independent reconciliation. Authentication never waits for Stripe. No customer SDK upgrade is required and all retained SDK archives remain unchanged.",
			"Explicit self-hosted mode enables all product capabilities without Stripe. Docker Compose, initial-administrator setup and backup/upgrade guidance are included. The complete AllAuth platform source is published under MIT in a clean public repository with upstream and third-party notices retained; private operational history is excluded.",
		],
		publishedAt: "2026-11-11T00:34:00.000Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl:
			"https://allauth.co/releases/platform-commercial-preview-2026-11-11",
		sourceUrl:
			"https://github.com/allauth-co/allauth-platform/tree/platform-commercial-preview-2026-11-11",
		announce: false,
		provenance: [
			{
				kind: "release",
				details:
					"Preview notes prepared on 11 November 2026 after local billing, entitlement, PostgreSQL concurrency, SDK-compatibility, typecheck and real Stripe sandbox checks. Hosted checkout and enforcement are explicitly disabled for the infrastructure rollout. Production deployment, source publication and live-launch evidence are recorded separately in the release receipt; this preview does not claim those outcomes.",
				files: [
					"lib/billing",
					"migrations/017-workspace-billing.sql",
					"migrations/018-commercial-entitlements.sql",
					"compose.self-host.yml",
					"docs/SELF_HOSTING.md",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-in-app-mfa-2026-11-07",
		slug: "platform-in-app-mfa-2026-11-07",
		title: "In-app two-factor verification for shared sign-in",
		summary:
			"Opted-in applications can collect the central AllAuth authenticator or backup code in their own sign-in screen, while native verification and OAuth remain authoritative. Existing integrations keep the hosted challenge.",
		notes: [
			"Requires SDK 1.4.6 and the explicit brokerTwoFactor server option with the matching portable SignIn component. Existing customer packages, hosted integrations and direct application-owned providers are not changed automatically.",
			"The encrypted five-minute handoff is bound to the registered broker, exact app origin and an initiating-browser secret. Native factor consumption, attempt budgets, lockout, rate limiting and OAuth state/PKCE remain enforced; central cookies are never copied into the application.",
			"JSON-based primary sign-ins continue from the hosted page only after checking the native signed live pending cookie and signed authorization query. Missing, forged, expired, tampered or unsupported context retains the hosted flow.",
			"A one-use completion receipt restores the platform session only in the original browser, then resumes native OAuth and any required consent. The receipt lasts one minute; the native OAuth request expiry remains authoritative. No database migration is needed.",
		],
		publishedAt: "2026-11-06T21:40:15.280Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		changelogUrl: "https://allauth.co/releases/platform-in-app-mfa-2026-11-07",
		sourceUrl: null,
		announce: true,
		provenance: [
			{
				kind: "deployment",
				details:
					"The initial in-app broker MFA service reached Railway SUCCESS in deployment 91002ca2-b1ce-46b2-bbde-95e0ca47c6ea at 2026-11-06T21:40:15.280Z from merge 4d6fcf973eaa24b74cf3ebd7fe63b3766cc2e301. Production smoke testing then identified the JSON-primary hosted-page continuation gap; a focused regression reproduced it on the original service. The continuation now requires a signed unexpired native pending cookie and signed broker query. Final corrected deployment and browser acceptance are recorded separately in the release receipt.",
				files: [
					"broker-two-factor.ts",
					"mfa.ts",
					"two-factor/page.tsx",
					"broker-login.test.ts",
					"allauth-in-app-two-factor.mdx",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-support-cleanup-2026-11-06",
		slug: "platform-support-cleanup-2026-11-06",
		title: "Acknowledge already-ended application support sessions",
		summary:
			"Allows an application to finish cleanup after an earlier native support session and its short-lived binding have both disappeared. The fallback acknowledges absence without granting authority over any existing session.",
		notes: [
			"The absence-only acknowledgement requires a current application support registration, exact signed main-app/project transport and a live ordinary native actor. It performs no session mutation and discloses no additional session identifiers.",
			"Any existing native session still requires the complete retained actor/session/audit proof before it can be revoked. Missing or forged transport, an unrelated origin, no live actor and disabled delegation remain denied.",
			"Existing bound cleanup, 24-hour receipts, ordinary sign-in and immutable SDK 1.4.5 remain compatible.",
		],
		compatibility: "platform-update",
		publishedAt: "2026-11-06T03:30:00.701Z",
		dateConfidence: "known",
		sourceUrl: null,
		changelogUrl:
			"https://allauth.co/releases/platform-support-cleanup-2026-11-06",
		provenance: [
			{
				kind: "release",
				details:
					"A failing-first fixture reproduced the expired-binding/already-deleted-session cleanup error. Forty-five support/introspection regressions pass, including repeat-safe absence acknowledgement, preserved ordinary actor sign-in, unsigned/cookieless/wrong-origin/disabled-policy denial and refusal to touch existing sessions lacking their full binding. Service typecheck, production build and immutable SDK checks passed before deployment.",
				files: [
					"support-plugin.ts",
					"support-plugin.test.ts",
					"allauth-support-sessions.mdx",
				],
			},
			{
				kind: "deployment",
				details:
					"Railway deployment d559b8a9-f7fe-4a92-b36e-ce5eace30105 of source 5485ca2966c9cb1f58b5493dddce9fd05ed2eb36 reached SUCCESS on 2026-11-06T03:30:00.701Z. Service readiness, anonymous native session response and an existing verified management session passed after deployment. Application browser cleanup acceptance is recorded separately.",
				files: ["support-plugin.ts", "support-plugin.test.ts"],
			},
		],
		announce: true,
	},
	{
		kind: "platform",
		id: "platform-support-introspection-2026-11-06",
		slug: "platform-support-introspection-2026-11-06",
		title: "Preserve support proof during optimized session checks",
		summary:
			"Fixes application-initiated support sessions ending immediately after handoff when the optimized server session-check path omitted the original verified request context.",
		notes: [
			"Optimized native session checks retain the verified signed request so support-origin, integration-version and actor/session proofs are checked by the same native hooks as HTTP requests.",
			"Ordinary application actors remain ordinary users; the fix grants no native administrator authority and retains missing/forged-origin denial, native expiry, original-session revocation, safe status and cleanup.",
			"The published SDK 1.4.5 archive and all existing SDK/cookie/request contracts are unchanged. Applications need no dependency upgrade for this service correction.",
		],
		compatibility: "platform-update",
		publishedAt: "2026-11-06T03:02:26.177Z",
		dateConfidence: "known",
		sourceUrl: null,
		changelogUrl:
			"https://allauth.co/releases/platform-support-introspection-2026-11-06",
		provenance: [
			{
				kind: "release",
				details:
					"An actual SDK handoff routed through optimized native ingress reproduced immediate null-session failure before the patch. Focused native support/session suites, forged and missing-origin denial, safe status/cleanup, service typecheck, production build and immutable SDK checks passed before deployment.",
				files: [
					"session-introspection.ts",
					"route.ts",
					"support-plugin.test.ts",
				],
			},
			{
				kind: "deployment",
				details:
					"Railway deployment 6d1ba4bc-f048-4341-9e2e-65c02b580825 of source 1fdefce701a2675f754940dd944f6f272b55d9e9 reached SUCCESS on 2026-11-06T03:02:26.177Z. Service readiness, anonymous native session response and an existing verified management session passed after deployment. Browser handoff acceptance is recorded separately.",
				files: [
					"session-introspection.ts",
					"route.ts",
					"support-plugin.test.ts",
				],
			},
		],
		announce: true,
	},
	{
		kind: "platform",
		id: "platform-application-backends-2026-11-06",
		slug: "platform-application-backends-2026-11-06",
		announce: true,
		dateConfidence: "known",
		title: "Scoped backend directory and native application support",
		summary:
			"Adds explicit environment-scoped backend directory reads, silent pending-invitation migration and native application-initiated support without installing workspace administrator sessions in an application.",
		notes: [
			"Separate expiring directory:read credentials are issued once, stored as hashes and revocable immediately. Bounded user, organisation, membership and role reads grant no session, mutation or management authority.",
			"Verified backend directory credentials use shared admission of 20 reads per second with 120 immediate burst credits per project/key. Invalid credentials keep existing request protection; no completed authorization result is cached.",
			"Management-only pending invitation import preserves original recipients, roles, inviters and expiry with immutable source provenance. Dry runs and repeat-safe applied results send no email; manual resend remains explicit.",
			"Application support requires opt-in isolated callback and fixed canonical-app authorisation. Original native actor/session proof and one-use PKCE handoff bound target sessions to 15 minutes. Applications must enforce their own current administrator/context roles.",
			"The MCP login prompt explicitly separates the MFA method choice from hidden code entry and permits bounded corrections to a mistaken method choice before exchanging the grant.",
		],
		publishedAt: "2026-11-06T02:24:34.917Z",
		compatibility: "platform-update",
		sourceUrl: null,
		changelogUrl:
			"https://allauth.co/releases/platform-application-backends-2026-11-06",
		provenance: [
			{
				kind: "deployment",
				details:
					"Railway deployment 05684a31-e96e-47d5-9dfe-a539b212ab65 of source a40320c4c21918f3e48334382ff18eeac160a2df reached SUCCESS on 2026-11-06T02:24:34.917Z after applying the included migrations. Public service health, SDK 1.4.5 downloads and the existing verified root-management session were checked separately. Individual application opt-in and production migration acceptance remain integration rollout work.",
				files: [
					"backend-credentials.ts",
					"service-directory.ts",
					"service-directory-transport.ts",
					"invitation-import.ts",
					"support-plugin.ts",
					"login.ts",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-session-introspection-2026-10-30",
		slug: "platform-session-introspection-2026-10-30",
		title: "Resilient session checks for existing integrations",
		summary:
			"Verified application-server session checks gain shared sustained and burst admission, bounded overlap combining and clear diagnostics. Existing SDK integrations receive the service-side fix without upgrading, while live session verification and revocation remain authoritative.",
		notes: [
			"Verified signed session checks use continuous admission of 20 checks per second per project/session with 120 immediate burst credits, shared through PostgreSQL across service replicas.",
			"Each caller verifies its request and consumes its own admission. Identical checks can combine while admission is pending; each group closes before the live native lookup starts. Responses and cookie headers are independent.",
			"No completed authentication result is cached. New arrivals cannot join an older authority read, and failures do not grant authentication. Password, MFA, recovery and invalid-request protections retain their existing paths.",
			"HTTP 429 retains Retry-After and adds ALLAUTH_SESSION_CHECK_RATE_LIMITED. Credential-free diagnostics distinguish rate refusal, invalid sessions, verification failure and service failure.",
			"The unchanged 1.0.0 proxy passed local multi-user and two-replica prevention tests, including 384 clustered checks and 2,640 checks over a full sustained minute. These fixtures are compatibility evidence, not a production capacity claim.",
		],
		publishedAt: "2026-10-30T02:44:35Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		announce: false,
		sourceUrl: null,
		changelogUrl:
			"https://allauth.co/releases/platform-session-introspection-2026-10-30",
		provenance: [
			{
				kind: "release",
				details:
					"Service-side admission, coordination, revocation, isolation, failure-recovery and unchanged-archive compatibility regressions passed locally. Deployment and production integration verification are recorded separately in the release receipt.",
				files: [
					"session-introspection.ts",
					"session-introspection-admission.ts",
					"session-check-coordinator.ts",
					"SESSION_INTROSPECTION_VALIDATION.md",
				],
			},
		],
	},
	{
		kind: "platform",
		id: "platform-release-notifications-2026-10-30",
		slug: "platform-release-notifications-2026-10-30",
		title: "Release notifications and compatibility safeguards",
		summary:
			"Adds an account-wide release notification centre, optional update emails and compatibility checks for immutable SDK downloads.",
		notes: [
			"Adds an account-wide unread notification centre with persistent read state and release email preferences.",
			"Verified workspace owners and admins can receive release alerts through durable jobs with retries, eligibility checks and opt-out handling.",
			"Optional SDK-version reports provide advisory update information without granting access or requiring a customer's repository.",
			"Immutable archive checks and legacy proxy compatibility gates protect previously published SDK packages and existing integrations.",
		],
		publishedAt: "2026-10-30T01:14:16Z",
		dateConfidence: "known",
		compatibility: "platform-update",
		announce: false,
		sourceUrl: null,
		changelogUrl:
			"https://allauth.co/releases/platform-release-notifications-2026-10-30",
		provenance: [
			{
				kind: "deployment",
				details:
					"Verified service deployment, authenticated dashboard/API checks, public archive checks and update email acceptance checks support this release record.",
				files: [],
			},
		],
	},
];

/** Historical archive backfills never create unread announcements or email jobs. */
export function activeSdkAnnouncements(
	now = new Date(),
	packageName?: SdkPackage,
): AnnouncedSdkRelease[] {
	return sdkReleases.filter(
		(release): release is AnnouncedSdkRelease =>
			release.announce &&
			Date.parse(release.publishedAt) <= now.getTime() &&
			(!packageName || sdkReleaseIdentity(release).packageName === packageName),
	);
}

/** Explicitly announced SDK and hosted-platform releases share account read state and email delivery. */
export function activeReleaseAnnouncements(
	now = new Date(),
): AnnouncedRelease[] {
	return [...sdkReleases, ...platformReleases]
		.filter(
			(release): release is AnnouncedRelease =>
				release.announce && Date.parse(release.publishedAt) <= now.getTime(),
		)
		.sort(
			(left, right) =>
				Date.parse(right.publishedAt) - Date.parse(left.publishedAt) ||
				left.id.localeCompare(right.id),
		);
}

/** Advisory version strings never participate in authentication or authorization. */
export function normalizedSdkVersion(
	value: string | undefined | null,
): string | null {
	return typeof value === "string" &&
		value.length <= 64 &&
		!/\s/.test(value) &&
		/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/.test(
			value,
		)
		? value
		: null;
}

/** Unknown clients remain unknown; a release notification must not suggest downgrading a newer SDK. */
export function sdkUpdateAvailable(
	observed: string | null,
	latest: string,
): boolean | null {
	if (
		!observed ||
		!normalizedSdkVersion(observed) ||
		!normalizedSdkVersion(latest)
	)
		return null;
	const [leftCore, leftPre] = observed.split("-", 2),
		[rightCore, rightPre] = latest.split("-", 2);
	const left = leftCore.split(".").map(Number),
		right = rightCore.split(".").map(Number);
	for (let index = 0; index < 3; index++) {
		if (left[index] !== right[index]) return left[index] < right[index];
	}
	return Boolean(leftPre && !rightPre);
}
