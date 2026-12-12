<!-- cspell:words organisation organisations -->

# AllAuth React SDK 2.2.0

The first-party React client uses the application's same-origin AllAuth proxy.
Install the versioned archive and use compatible React and React DOM versions
and the declared `lucide-react` peer. The Next.js peer is required for the
`@allauth/react/next` adapter. Import `@allauth/react/styles.css` in your app.
See [Upgrade from SDK v1](UI_UPGRADE.md) for changes to the optional UI entry.

For published versions, use the
[AllAuth SDK downloads](https://allauth.co/sdk).

## Optional integrations

Use the matching server and same-origin Next.js proxy before enabling these options. The service advertises optional capabilities for each environment. If you pass capabilities manually, synchronize `sms`, `phoneSettings`, `botChallenge`, `tenantBilling` and the provider settings with that environment. Published archives retain their original behavior.

- `SignIn` and `SignUp` accept opt-in `username`, `emailOtp`, `magicLink` and `enterpriseSSO`. Use the primary application origin and standard `/api/allauth` proxy for email links and enterprise OIDC. Register the app's `/api/allauth/sso/callback/PROVIDER_ID` with the identity provider. Keep SAML on the hosted flow.
- `useSession`, `useUser`, `useOrganization`, `useMembership`, `useOrganizationList` and `usePermission` share the provider client. Recheck permissions on the server. For verified users, `client.organization.joinManaged({ organizationId })` joins an open managed organization. See `docs/content/docs/integrations/allauth-react-authentication.mdx`.
- `SignIn` and the security section of the account UI include SMS sign-in and enrolment. Custom screens can import `PhoneSignIn` and `PhoneSettings` from `@allauth/react`. Pass the proxy base path to both. In the `complete` callback, continue MFA if `twoFactorRedirect` is true. Confirm a fresh session before granting access.
- `SignUp` handles Turnstile for email registration. In a custom form, call `useRegistrationChallenge(basePath, enabled)`, render `field`, honour `blocked`, include `fetchOptions` in `signUp.email` and call `reset()` after each submission. Send a separate challenge for SMS. Keep an alternative sign-in method available.
- Connected account buttons support a managed OpenID Connect provider and optional popup sign-in. The billing controls use the environment’s selected provider, plans and billing audience. Only owners can manage organisation billing.

See the platform guides `docs/content/docs/integrations/allauth-managed-services.mdx`, `allauth-managed-oauth.mdx` and `allauth-tenant-billing.mdx` for setup and rollout.

## Existing integrations

SDK 1.4.6 adds opt-in in-app verification for the shared AllAuth broker's authenticator and backup-code challenge. Use the matching portable `SignIn` component and standard `/api/allauth` proxy, then add `brokerTwoFactor: { signInUrl: "/sign-in" }` to the server's `createAllAuthProxy` options. Keep the sign-in page public. The option is disabled by default; older SDKs, services and unsupported integrations retain hosted MFA. Direct providers and application-account MFA keep their existing behaviour.

The application receives an expiring browser-bound handoff in HttpOnly cookies, submits the code through its signed proxy and follows a one-use completion redirect. Central session cookies remain on AllAuth; native attempt limits, lockout, single-use verification, OAuth state, PKCE and consent remain authoritative. A brief redirect restores the platform session after verification; required consent may still display its hosted screen. Use the default proxy base path for this option. See the repository guide `docs/content/docs/integrations/allauth-in-app-two-factor.mdx` for the full flow and rollout requirements.

SDK 1.4.5 adds opt-in isolated application support: set the server proxy support option `applicationReturnUrl` to the exact main-app administrator URL configured in the environment policy. The native support binding (actor kind/session, application audit ID and context) is preserved without exposing credentials; support end returns that checked application destination. Existing console support and ordinary sessions remain compatible. Browser native endpoints retain their existing allowlist; the host application must enforce its support-origin permissions and restrict native writes.

SDK 1.4.4 introduced the following compatible proxy behavior. Its Next.js application proxy forwards AllAuth's `Retry-After` response header unchanged, including numeric delays and HTTP dates in JSON or streamed responses. HTTP 429, stable JSON error codes, scoped cookie headers and existing request signatures remain compatible. Previously published archives are immutable.

AllAuth's service-side session-check resilience fix works with existing SDK versions. Upgrade your pinned package and rebuild your application to forward `Retry-After` through the proxy to browsers. This SDK change adds no automatic retries, completed session-result cache or customer dependency upgrades.

SDK 1.4.2 refines the native account dialog and preserves profile editing after a successful save. Account actions continue to use native AllAuth sessions and the selected environment's policy.
`UserButton variant="avatar" managementMode="modal"` accepts an optional async `onProfileUpdated` callback after the native profile has been saved and the session refreshed. Use this callback to synchronize the application's own member profile. The SDK owns the dialog, forms, security actions and responsive layout.

SDK 1.4.0 aligns signup with the selected environment's registration and email
verification policy. The optional `signUpEnabled` and
`emailVerificationRequired` capability flags hide disabled registration and
route completed signups to sign-in when verification is explicitly disabled.
Older servers retain the verification-first behavior. The optional `passwordPolicy`
capability supplies per-environment minimum/maximum length and optional uppercase,
lowercase, number and symbol requirements. Signup, reset and password-change forms
show and validate those rules; existing sign-in passwords remain usable. The default
is 8–128 characters with no composition requirements. An older server that omits
`passwordPolicy` uses the same client fallback; native server validation is authoritative.
Configure the rules in User & authentication → Email & password for the selected
application environment. This release also preserves
checked local return destinations through native authentication and recovery.

SDK 1.4.0 also accepts the optional `googleProvider` capability:
`"google"` selects the environment's direct Google client, `"allauth"` selects
the shared broker, and `null` accompanies `google: false`. Sign-in and signup
use that exact provider while preserving callback and MFA behavior. Older servers
that omit the field keep the shared-broker behavior. Configure direct credentials
under User & authentication → Social connections for the exact environment.

SDK 1.3.4 adds opt-in `UserButton variant="avatar" managementMode="modal"` and
`OrganizationSwitcher variant="compact" managementMode="modal"`. Their existing
page/card defaults remain available.

`UserProfileModal` and `OrganizationProfileModal` are controlled with `open` and
`onClose`; their initial sections are `profile`/`security` and
`general`/`members`/`teams`/`roles` (the last two are in working 1.4.0).
`UserProfile section="profile" | "security" | "all" embedded` and
`OrganizationProfile view="general" | "members" | "teams" | "roles" embedded` also work in app pages.

Organisation callbacks receive real native organisations after `setActive`:
`onSelect`, `onCreate`, and `onOrganizationChange(org, reason)`, where reason is
`select`, `create`, `update`, `leave` or `delete`. App tenant provisioning remains
the host's responsibility. A failed creation callback can be retried without
creating another native organisation. Async update/deletion/leave callbacks are
awaited and failures remain visible.

Use only actual native session, membership and connected-account data. The
`allauth` broker provider is shown as AllAuth. All account/organisation operations
remain subject to native server permissions, and the SDK never supplies platform
administrator authority to an application.


SDK 1.3.4 adds `AccountSettings` with native Profile, Security and Organisations
tabs. It shares the same profile panels as `UserProfileModal`, including a photo
picker. `profileImageUpload` is an optional public capability (false on older
servers). Upload prepares an image URL draft; the user's explicit Save profile
applies it. Browser sessions remain separate sign-ins and are never deduplicated.

Dialog headers and navigation stay fixed while the main pane scrolls. Passkey
setup checks browser support and presents native cancellation, recent-login,
expired-challenge and verification errors without bypassing security checks.


SDK 1.3.4 preserves email invitation intent on `AccountSettings` with optional
`invitationId` or the account page's validated `?invitation=`. Accept remains an
explicit native action for the verified invited email. Fresh membership, active
organisation and session are checked before host `onSelect`/selection callbacks;
failed application setup retries without accepting twice. Existing members can
use Open workspace when an old invitation is already closed. In SDK 1.3.4,
`SignIn` and `SignUp` automatically preserve a bounded, checked local `returnTo`
through their links and email/Google callbacks. Explicit component callback
props take precedence; invalid query values fall back to the provider callback.
Custom authentication forms must carry the checked destination themselves.

**Working 1.4.0 feature:** `SignUp` accepts an optional `checkEmailUrl` for the local page shown after a
successful email signup that has no session:

```tsx
<SignUp checkEmailUrl="/check-email" afterSignUpUrl="/workspace" />
```

Keep `/check-email` public. `afterSignUpUrl` remains the callback in the
verification email and the destination for signup with a usable session; Google
signup also keeps this final callback. `checkEmailUrl` only controls the pending
email step and must be a path within the app. No email address or credential is
added to it. Without this prop, the card shows a dedicated Check your email state
and hides signup and Google controls. Keep the mounted form during session
refreshes so a background check does not erase the signup result.

When a checked return intent exists, `checkEmailUrl` carries it as `returnTo` so
the pending-email page can keep its sign-in link connected to the original task.
The verification email still points to the final destination.

The return helpers are exported from `@allauth/react`:

- `safeAuthReturnTo(value, basePath?)` validates local destinations up to 2048
  characters and rejects API/proxy paths, encoded aliases and external origins.
- `resolveAuthReturnTo(explicit, query, fallback, basePath?)` applies the explicit
  component target, checked query, then provider fallback in that order.
- `withAuthReturnTo(path, intent?)` carries an already checked intent through a
  local link, retaining other query fields and its fragment.
- `useAuthReturnTo(explicit, fallback, basePath?)` reads the browser query after
  hydration and observes router re-renders and browser history without storage.

A full-page native MFA challenge can also read a checked `callbackUrl` when
`challenge=two-factor` and `returnTo` is absent. Native verification is still
required before navigating.

Working 1.4.0 adds native Teams and Roles organization settings. Teams support
creation, renaming, confirmed deletion and explicit membership changes. Native
team rosters require the signed-in user to belong to that team; opening a roster
never joins automatically. Roles support custom permission creation/editing and
confirmed deletion. Role names stay fixed after creation to preserve member and
invitation references, and assigned roles cannot be deleted from the UI.

Organization controls check each native server permission, including delegated
custom roles. Member and invitation selectors include readable custom roles;
permission failures keep editing unavailable. Organization/account changes clear
drafts and invalidate pending operation callbacks. Applications must update the
same-origin proxy along with the SDK to allow native permission and role routes.

## Connected-app support

SDK 1.4.0 supports an explicit handoff from an existing console support
session. Enable `supportAccess: { enabled: true, basePath: "/api/allauth" }` in
`createAllAuthProxy`, and add `supportAccess` to your shared `AllAuthProvider`.
The server option accepts an optional fixed local
`afterStartUrl` (default `/`). Keep the provider mounted across app navigation.

Register the exact `https://your-app.example/api/allauth/support/callback` URL
in the environment's User & authentication → Support access settings, enable it
and save. Its origin must already be registered. HTTP is allowed only for local
loopback development. The custom server/proxy/provider paths must match.

Start impersonation from Users, then select Open connected app. The banner shows
the real actor, target and expiry. State, PKCE and one-use codes bind the exchange
to that browser and app; session credentials stay in HttpOnly cookies. The same
native support session is revoked from either domain. End support session restores
the app's prior sign-in only while it remains valid, preserving its original
expiry/persistence and any newer sign-in. Restoration is available for up to
20 minutes and is invalidated by server integration-key rotation. Credentials
and other sensitive identity changes remain blocked during support.

This requires the matching service deployment and SDK update. Existing app
integrations remain disabled until explicitly configured; do not enable the
generic one-time-token endpoint or copy native credentials into redirect URLs.

### Sign in with Apple

The native server advertises optional `apple` and `appleProvider` capabilities only for an environment configured with its own Apple credentials. `SignIn` and `SignUp` then render Continue with Apple and preserve the same-origin return path. Do not pass signing keys to the provider component.

### Continue with Microsoft

The optional `microsoft` and `microsoftProvider` capabilities advertise the environment's native Microsoft connection. `SignIn` and `SignUp` automatically render Continue with Microsoft, preserve return paths and continue native MFA. Omitted or disabled Microsoft capabilities hide the button. Configure the exact environment's server-only `ALLAUTH_PROJECT_MICROSOFT_PROVIDERS` entry and Microsoft Entra Web return URL; see `docs/content/docs/integrations/allauth-tenant-microsoft.mdx`.

Google, Apple and Microsoft belong in every new app's setup review. Use the standard components without hardcoded capability flags or a manually maintained provider list. Each environment still requires its own registered provider configuration, and existing apps need the new SDK archive to receive new buttons.

The Next.js proxy canonically serializes outgoing query parameters before signing
and sending them. This matches Next ingress encoding for mobile Google callbacks
containing `%20` spaces. It groups repeated keys and orders integer-like keys as
Next does, while preserving every value, repeated value order and opaque
state/code data. Custom proxies must sign the exact canonical URL they send;
signature verification remains required.

The Next.js proxy supports Apple's exact HTTPS `form_post` callback while preserving signed OAuth state and all other POST origin checks. Deploy matching server and SDK changes together. See `docs/content/docs/integrations/allauth-tenant-apple.mdx` for the server-only environment map, HTTPS return URLs, private-relay continuity and mail prerequisites.

Owned-photo lifecycle availability is a separate optional boolean, `profileImageOwnershipAndDeletion` (false when absent). Native integrations that require owner-bound draft erasure must require both this flag and `profileImageUpload`. Legacy branding-backed upload availability alone does not establish user erasure. See the owning-service [source and rollout contract](../../../docs/content/docs/integrations/allauth-owned-profile-photos.mdx); no new provider configuration is activated by this SDK field.

SDK 1.4.3 prevents read-only organisation requests from refreshing active organisation data and combines fully granted profile permissions into one request. Run `pnpm --dir apps/auth run sdk:pack` to package a release; the real-client request-budget check must pass before packaging and every service build verifies the current archive matches its SDK source. Previously published archives stay immutable.

## Organisation membership and access keys

Use `client.organization.enrollment.discover()` to list offers for the signed-in user's verified email domain. Call `accept(organizationId)` for an invitation or `request(organizationId)` for a suggestion. Applicants may call `withdraw(organizationId)`. Reviewers with the required permissions can call `queue(organizationId, offset)` and `review(organizationId, requestId, "approve")` or choose `"reject"`. The server rechecks the domain and permissions at the time of the decision. The member-only `profile(organizationId)` method returns public metadata and assigned application role information.

With machine access enabled, use `client.organization.accessKeys.list(organizationId)`, `create({ organizationId, name, audience, scopes })`, `rotate({ organizationId, id })` and `revoke(organizationId, id)`. Only create and rotate return the new key. Show it once to the authorised user and keep it out of logs and browser storage. API consumers use it on their server. Both sets of methods need the matching signed proxy.

## Account and agent controls

For registration policies use `client.registration.request({ email })` with a fresh challenge when required. Record acceptance with `client.registration.accept({ accepted: true, url, version })` only after showing the current terms and obtaining explicit agreement.

Use `client.deviceAccounts.list()` to find other verified accounts on this browser. Call `switch({ handle })` or `remove({ handle })` on the same object using a current handle. Reload the page and discard account-specific state after switching.

Use `client.agentTasks.list()` to display the current owner's tasks. Render names and reasons as plain text. Explain every capability in trusted application copy. After the owner explicitly chooses, call `client.agentTasks.decide({ task_id, capabilities, action })` with the displayed list and either `"approve"` or `"deny"`. Call `client.agentTasks.revoke({ task_id })` to stop an open task. Refresh the list after each decision. Agent execution is separate and requires signed requests.

React applications can render `<AccountSwitcher />` inside the provider. The prebuilt `SignUp` form follows the project's waitlist and terms settings. Use the same version for the browser and Next.js proxy.

Use `client.issueTemplateToken({ template: "reports" })` for a configured token template when signed in. Use the returned `jwt` only with its configured audience. Keep it in memory, discard it by `expiresAt`, and never treat it as an AllAuth session. The receiving service must verify the dedicated issuer, signature, type, expiration and audience.
