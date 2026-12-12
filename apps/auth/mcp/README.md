# AllAuth MCP

Manage the hosted AllAuth service from Codex, Claude Code, Claude Desktop, and other local stdio MCP clients. This package uses the existing management HTTP APIs with an authorized AllAuth root-account session. It does not require browser automation for supported operations.

See [INSTALL.md](./INSTALL.md) for build, Google/device login, optional password login, client configuration, skill installation, and local archive distribution. Node.js 22.14 or newer and pnpm are required. The package is not published to a registry.

## Coverage

The catalog defines **93 tools**. Local connection policy exposes **82 by default**, **32 in read-only mode** and all 93 when sensitive tools and writes are enabled. Every call still passes the service’s authorization and tenant checks.

| Operation family | Supported controls |
| --- | --- |
| Workspaces | List, create, rename, delete empty workspaces; inspect members and invitations; change member roles; remove members; send, resend, cancel, and accept invitations. |
| Application environments | List authorized environments; provision Development or Production in an explicit workspace; rotate proxy credentials. Provisioning, rotation and backend credential creation require sensitive tools. |
| Domains | List and add custom authentication domains; obtain DNS requirements; check verification; remove domains. DNS-provider changes remain outside these tools. |
| Users | Search, inspect, create, ban/unban, change roles, replace supplied application metadata, revoke sessions, and delete users in one exact application environment. |
| Organizations | Search and inspect organizations; page and search all members, team rosters, teams, roles and invitations; create, update, delete; manage membership and access. Existing ownership and directory-management rules apply. |
| Authentication and branding | Read and update versioned authentication policy; read and update complete application branding; upload inline image assets. Branding is shared by the application's environments. |
| Activity and sessions | Read overview counts, UTC analytics and cohorts, retained events and detailed logs; list safe session attributes and revoke a session by ID. |
| Abuse protection | Read and update the environment policy; add and remove IP/email-domain rules. |
| Webhooks | List endpoints and delivery metadata; create/delete endpoints; rotate signing secrets; requeue eligible failed deliveries. Secret-returning actions require sensitive tools. |
| OAuth clients | Read environment-native clients; platform administrators can list/create/update/delete root-platform integration clients. Creation requires sensitive tools. |
| Managed SCIM | List and create connections bound to an existing verified organization SSO provider; rotate/revoke credentials; decommission connections. Credential-returning actions require sensitive tools. |

Exact input schemas and the enabled tool list are available through `allauth://capabilities`. Read `allauth://guide` for operating guidance. The `allauth_setup` prompt starts application setup; `allauth_investigate_user` starts an investigation with read operations.

`allauth_organization_get` returns a bounded summary, not a complete directory.
Use `allauth_organization_members_list`, `allauth_organization_teams_list`,
`allauth_organization_roles_list` and `allauth_organization_invitations_list`
with `search`, `limit` (1–100) and `offset`. Follow each response's `total`,
`limit` and `offset` until the requested records are covered. Members accept
`teamId` to read a team roster and `excludeTeam: true` to find organization
members available to add to that team. `allauth_users_list` accepts
`excludeOrganizationId` to find users outside an organization's membership.
These reads require the accompanying service routes to be deployed; the local
MCP build alone does not add them to a deployed server.

## Authentication and boundaries

`login` defaults to device authorization: the terminal prints an approval URL and user code, and the user completes one browser approval using their Google-connected AllAuth account. The CLI does not open the browser or ask for a Google password. It polls until approval, denial, expiry, or an error. If AllAuth requires MFA, the terminal then prompts for a hidden TOTP or one-use recovery code, even when browser MFA was completed. Keep codes in that local prompt. The CLI verifies workspace access before saving the signed management cookie. Subsequent MCP operations run without the browser until the session expires.

If terminal MFA is interrupted, run `login` again with the same origin to resume the active challenge for up to ten minutes. `login --restart` requests a fresh browser approval. The CLI stores the pending challenge separately from its usable management sessions and checks workspace admission after MFA succeeds. If the connection drops after the MFA challenge headers arrive, the CLI continues with that challenge. If the server has consumed the grant and the entire response was lost, run `login` for a new approval.

After a successful management request using the private login store, the CLI checks the same signed session with AllAuth at most once per five-minute window. The server may extend a remembered, still-valid session under its configured policy. An idle CLI sends no renewal requests. Expiry and revocation still require a new login. Public health checks and externally supplied cookies do not trigger renewal. A temporary renewal failure leaves the completed operation intact.

Device login requires the matching app-local server integration that returns a signed native session cookie to this first-party MCP flow. Its deployment and live sign-in must be verified separately from the package build. A device access token is never used as a management cookie or bearer token, and a missing session cookie prevents persistence.

`login --method password` retains terminal-only email/password login with TOTP or one-use recovery codes. It requires an existing AllAuth password credential; a Google password cannot authenticate a Google-only AllAuth account this way. The CLI does not automate SSO provider login, passkeys, or email-only MFA in the terminal, or change the account's enabled methods. Existing authorized cookie sessions remain an alternative private credential source.

Both methods save sessions in a private, origin-specific local store. `doctor` checks the configured session. `logout` forgets the saved local session; it does not revoke it remotely. When invoking a source-package script use `pnpm run login`; `pnpm login` is the separate package-registry command.

Workspace authority does not grant access to administer platform users, impersonate users, reset arbitrary passwords or write native OAuth clients through MCP. The sensitive Google settings tool can save direct provider credentials for a selected project. Enterprise SSO provider changes require a separate tenant session. Managed SCIM setup uses an existing verified SSO provider. Import tools support bounded Clerk user and pending invitation batches. DNS-provider changes, infrastructure variables and deployment stay outside these tools.

`allauth_user_metadata_update` replaces only supplied application-owned metadata objects. Omit an object to retain it. AllAuth reserves `privateMetadata.allauthClerkMigration` for import provenance, including when clearing application private fields with an empty object. User detail reads omit private metadata. Never place passwords, private metadata or credential values in chat. The local sensitive-tools switch controls tool availability. It does not redact ordinary tool arguments or public metadata.

This package exposes **stdio only**. It does not host an HTTP/SSE MCP endpoint, OAuth authorization server, public connector, or Claude Desktop extension bundle. AllAuth's service origin is an ordinary HTTP API origin and is not a remote MCP endpoint. Better Auth's separate `@better-auth/mcp` authentication plugin does not install this management server.

## Connection controls

- `ALLAUTH_URL`: exact service origin, defaulting to `https://allauth.co`; HTTPS is required except for loopback development.
- `ALLAUTH_READ_ONLY=true`: hides write tools and independently rejects a non-GET operation at the server boundary.
- `ALLAUTH_ALLOW_SENSITIVE=true`: enables tools that can return integration credentials. Disabled by default.
- `ALLAUTH_COOKIE`, `ALLAUTH_COOKIE_FILE`, `ALLAUTH_CREDENTIALS_FILE`: private credential sources described in [INSTALL.md](./INSTALL.md).

Discovery works before login. Tools have strict schemas and fixed API routes; callers cannot choose arbitrary URLs, headers, or methods. The HTTP client sends the configured origin, refuses redirects, bounds response size and time, and avoids returning response bodies in errors. Directory and audit tools support bounded pages and filters.

Mutation outcomes can be uncertain after a timeout. Read the resource before retrying. Invitations and webhook retries can contact other systems or people; perform them only when the user's task authorizes that action. Provider acceptance, queued delivery, and domain registration are separate from confirmed delivery or verification.

## Develop and package

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm exec vitest run src/catalog.test.ts src/client.test.ts src/server.test.ts
pnpm build
pnpm pack --pack-destination /absolute/path/package-output
```

Run these commands from `apps/auth/mcp/`. Tests use local fixtures or injected HTTP boundaries; live production mutation is not required. The archive includes the built CLI/server, the portable `skills/allauth/` skill, and installation guidance. Installing the skill alone does not connect the server or grant access.
