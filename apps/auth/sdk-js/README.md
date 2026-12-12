# @allauth/js

Use AllAuth from browser JavaScript with a same-origin signed proxy. The package supplies ES modules and TypeScript declarations. It has no React dependency.

Install the verified archive with `pnpm add ./allauth-js-1.1.0.tgz`. Mount the server SDK's `createAllAuthProxy` at `/api/allauth/*` or use the matching Next.js adapter. Keep the project proxy secret on your server.

## Render a signed-in state

```ts
import { createAllAuthClient } from "@allauth/js"

const auth = createAllAuthClient({
  basePath: "/api/allauth",
  onTwoFactorRedirect: () => showSecondFactorForm(),
})

const stop = auth.subscribeSession(({ data, error, isPending }) => {
  if (isPending) return showLoadingState()
  if (error) return showRetry(error.message, error.retryAfter)
  if (data) return showProfile(data.user)
  showSignInForm()
})

// Call stop() when the view is removed.
```

Create the client in the browser. Session subscribers share one request and refresh on identity changes. For a single read, use `await auth.getSession()`. A successful signed-out read has null data and a null error. Keep a failed read distinct from signing out.

## Sign in

```ts
const result = await auth.signIn.email({ email, password })
if (result.error) showError(result.error.message)
else if (!result.data?.twoFactorRedirect) await refreshAccount()
```

Submit a second factor with `auth.twoFactor.verifyTotp({ code })` or `auth.twoFactor.verifyBackupCode({ code })`. Confirm an active session before displaying account data. Enforce access separately on the server.

Use `auth.emailOtp.sendVerificationOtp({ email, type: "sign-in" })` followed by `auth.signIn.emailOtp({ email, otp })` for email codes. For an enabled phone provider use `auth.phone.status()`, `auth.phone.sendCode({ phone, purpose: "sign-in" })` and `auth.signIn.phone({ id, code })`. A protected SMS send or registration needs a fresh challenge in the request's `x-allauth-challenge` header. Enrolment requires a recent eligible account session.

For social sign-in, call `auth.signInWithPopup({ provider: "google", callbackURL: "/account" })` from a user gesture. Use a registered callback on the same origin. Provider availability depends on the application environment.

## Organisations and billing

Read memberships with `auth.organization.list()`, choose a membership using `auth.organization.setActive({ organizationId })` and check a scoped action using `auth.organization.hasPermission({ organizationId, permissions: { member: ["create"] } })`. A browser result can guide the interface. Verify the actor's permission again on your server.

For an enabled customer billing integration, `await auth.billing.state({ organizationId })` reads subscription status. Omit the organisation for an individual account. Billing methods reject on failure. Create a checkout only after an authorised user explicitly selects a plan.

## Organisation membership and access keys

Use `client.organization.enrollment.discover()` to list offers for the signed-in user's verified email domain. Call `accept(organizationId)` for an invitation or `request(organizationId)` for a suggestion. Applicants may call `withdraw(organizationId)`. Reviewers with the required permissions can call `queue(organizationId, offset)` and `review(organizationId, requestId, "approve")` or choose `"reject"`. The server rechecks the domain and permissions at the time of the decision. The member-only `profile(organizationId)` method returns public metadata and assigned application role information.

With machine access enabled, use `client.organization.accessKeys.list(organizationId)`, `create({ organizationId, name, audience, scopes })`, `rotate({ organizationId, id })` and `revoke(organizationId, id)`. Only create and rotate return the new key. Show it once to the authorised user and keep it out of logs and browser storage. API consumers use it on their server. Both sets of methods need the matching signed proxy.

## Account and agent controls

For registration policies use `client.registration.request({ email })` with a fresh challenge when required. Record acceptance with `client.registration.accept({ accepted: true, url, version })` only after showing the current terms and obtaining explicit agreement.

Use `client.deviceAccounts.list()` to find other verified accounts on this browser. Call `switch({ handle })` or `remove({ handle })` on the same object using a current handle. Reload the page and discard account-specific state after switching.

Use `client.agentTasks.list()` to display the current owner's tasks. Render names and reasons as plain text. Explain every capability in trusted application copy. After the owner explicitly chooses, call `client.agentTasks.decide({ task_id, capabilities, action })` with the displayed list and either `"approve"` or `"deny"`. Call `client.agentTasks.revoke({ task_id })` to stop an open task. Refresh the list after each decision. Agent execution is separate and requires signed requests.

Use `client.issueTemplateToken({ template: "reports" })` for a configured token template when signed in. Use the returned `jwt` only with its configured audience. Keep it in memory, discard it by `expiresAt`, and never treat it as an AllAuth session. The receiving service must verify the dedicated issuer, signature, type, expiration and audience.
