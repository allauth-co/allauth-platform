import type { Pool } from "pg";
import type { AuthPolicy } from "./auth-policy/policy";
import type { AuthEnvironment } from "./configuration";
import { projectEmailEnvironment, setting } from "./configuration";
import { webhookEventTypes } from "./control/webhook-contract";
import { reactInvitationEmail } from "./email/invitation";
import { emailConfigured, sendAuthEmail } from "./email/send";
import { providerOptions, readOAuth } from "./managed/oauth-storage";
import { createPlatformDeletionGuard } from "./platform-deletion-guard";
import type { createPlatformSessionRevocation } from "./platform-issuer-logout";
import { platformSocialProviders } from "./platform-social-providers";
import { platformCredentialRealm } from "./projects/credential-realm";
import type { LegacyMfaKeys } from "./projects/legacy-mfa-record";
import { createOwnedProjectEngine } from "./projects/owned-project-engine";
import { isOrganizationRoute } from "./projects/owned-project-organization";
import { createOwnedProjectPasswordSafety } from "./projects/owned-project-password-safety";
import { createOwnedProjectSCIMConsole } from "./projects/owned-project-scim-console";
import { allowedSsoDestination } from "./projects/owned-project-sso";
import { ssoManagementMethods } from "./projects/owned-project-sso-management";

const platformMethods = new Map<string, string>([
	["/list-accounts", "GET"],
	["/account-info", "GET"],
	["/link-social", "POST"],
	["/unlink-account", "POST"],
	["/get-access-token", "POST"],
	["/refresh-token", "POST"],
	["/api-key/list", "GET"],
	["/api-key/get", "GET"],
	["/api-key/create", "POST"],
	["/api-key/update", "POST"],
	["/api-key/delete", "POST"],
	["/admin/remove-user", "POST"],
	["/admin/get-user", "GET"],
	["/admin/list-users", "GET"],
	["/admin/list-user-sessions", "POST"],
	["/admin/has-permission", "POST"],
	["/admin/revoke-user-session", "POST"],
	["/admin/revoke-user-sessions", "POST"],
	["/admin/set-role", "POST"],
	["/admin/ban-user", "POST"],
	["/admin/unban-user", "POST"],
	["/admin/create-user", "POST"],
	["/admin/update-user", "POST"],
	["/admin/set-user-password", "POST"],
	["/admin/impersonate-user", "POST"],
	["/admin/stop-impersonating", "POST"],
	["/siwe/nonce", "POST"],
	["/siwe/get-nonce", "POST"],
	["/siwe/verify", "POST"],
	["/one-time-token/verify", "POST"],
	["/one-time-token/generate", "GET"],
	["/revoke-session", "POST"],
	["/revoke-sessions", "POST"],
	["/revoke-other-sessions", "POST"],
	["/list-sessions", "GET"],
	["/multi-session/revoke", "POST"],
	...Object.entries(ssoManagementMethods),
]);

/** Bind shared management handlers to the platform's existing accounts, permissions and cookie. */
export function createPlatformManagement(options: {
	database: Pool;
	env: AuthEnvironment;
	issuer: string;
	signingSecret: string;
	securitySecret: string;
	keys: LegacyMfaKeys;
	readPolicy: () => Promise<AuthPolicy>;
	trustedIP(request: Request): string | null;
	requireTrustedIP: boolean;
	trustedOrigins: readonly string[];
	revocation: Pick<
		ReturnType<typeof createPlatformSessionRevocation>,
		"deliver"
	>;
}) {
	const email = projectEmailEnvironment(options.env);
	const beforeDelete = createPlatformDeletionGuard(
		options.database,
		"administrator",
	);
	const checkPasswordSafety = createOwnedProjectPasswordSafety();
	const providers = platformSocialProviders(options.env, options.issuer);
	const pepper = setting(options.env, "SCIM_CREDENTIAL_HASH_SECRET");

	async function engine() {
		const policy = await options.readPolicy();
		const server = createOwnedProjectEngine(
			{
				database: options.database,
				project: { schemaName: "public", slug: "platform" },
				baseURL: options.issuer,
				basePath: "/api/auth",
				trustedOrigins: options.trustedOrigins,
				trustedIP: options.trustedIP,
				signingSecret: options.signingSecret,
				mfaKeys: options.keys,
				security: {
					services: { env: options.env, realmId: "platform" },
					secret: options.securitySecret,
					management: true,
					requireTrustedIP: options.requireTrustedIP,
				},
				policy,
				sdk: { personalApiKeys: true },
				passwordChange: { checkPasswordSafety },
				walletOrigin: options.issuer,
				agentHosts: true,
				analytics: true,
				platformBeforeDelete: beforeDelete,
				platformDeviceNotifications: emailConfigured(email),
				webhookManagement: {
					encryptionSecret: options.securitySecret,
					supportedEventTypes: webhookEventTypes,
				},
				platformOAuth: {
					defaultErrorURL: options.issuer + "/auth-error",
					tokenKeys: options.keys,
					...providers,
					...providerOptions(
						await readOAuth(options.database, "platform"),
						"platform",
						options.env,
						options.issuer + "/api/auth",
					),
				},
				deliverBackchannel: options.revocation.deliver,
				sso: {
					defaultErrorURL: options.issuer + "/auth-error",
					saml: true,
					tokenKeys: options.keys,
				},
				scim:
					pepper.length >= 32 ? { credentialHashSecret: pepper } : undefined,
				organization: {
					invitationEmail: {
						async send({ invitation, organization, inviter }) {
							await sendAuthEmail(email, {
								to: invitation.email,
								fromName: "AllAuth",
								subject: `You've been invited to ${organization.name} on AllAuth`,
								react: reactInvitationEmail({
									username: invitation.email,
									invitedByUsername: inviter.name,
									invitedByEmail: inviter.email,
									teamName: organization.name,
									teamImage: organization.logo ?? undefined,
									inviteLink: new URL(
										`/accept-invitation/${encodeURIComponent(invitation.id)}`,
										options.issuer,
									).href,
								}),
							});
						},
						onFailure: () =>
							console.error(
								"Platform organization invitation delivery failed.",
							),
					},
				},
			},
			platformCredentialRealm,
		);
		server.manageSCIMConsole =
			pepper.length >= 32
				? createOwnedProjectSCIMConsole({
						database: options.database,
						env: options.env,
						project: platformCredentialRealm,
						connector: { kind: "project-path" },
						credentialHashSecret: pepper,
						readWorkspacePrincipal: async () => null,
						readProjectPrincipal: server.readPrincipal,
					})
				: undefined;
		return server;
	}

	return Object.assign(
		async function dispatch(path: string, request: Request) {
			if (
				/^\/sso\/saml2\/sp\/acs\/[A-Za-z0-9._-]{1,128}$/.test(path) &&
				request.method === "GET"
			) {
				const session = await (await engine()).readPrincipal(request.headers);
				if (!session)
					return Response.redirect(
						new URL("/auth-error?error=invalid_request", options.issuer),
						302,
					);
				const url = new URL(request.url);
				const values = url.searchParams.getAll("RelayState");
				const target =
					values.length === 1 &&
					allowedSsoDestination(
						values[0]!,
						options.issuer,
						new Set([options.issuer, ...options.trustedOrigins]),
					);
				return Response.redirect(
					target &&
						(target.origin !== options.issuer ||
							target.pathname !== url.pathname)
						? target
						: options.issuer,
					302,
				);
			}
			if (
				!(
					platformMethods.get(path) === request.method ||
					isOrganizationRoute(path) ||
					path.startsWith("/control/") ||
					/^(?:\/(?:agent|host|capability)\/|\/agent-configuration$|\/sso\/saml2\/(?:sp\/slo|logout)\/)/.test(
						path,
					) ||
					path.startsWith("/scim/v2/") ||
					/^\/sso\/(?:callback|saml2\/sp\/acs)\/[A-Za-z0-9._-]{1,128}$/.test(
						path,
					)
				)
			)
				return;
			if (path.startsWith("/scim/v2/") && pepper.length < 32)
				return Response.json(
					{ detail: "Directory authentication is unavailable." },
					{ status: 503, headers: { "cache-control": "no-store" } },
				);
			return (await engine()).dispatch(request);
		},
		{ engine },
	);
}
