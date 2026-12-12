# @allauth/js

Use AllAuth from browser JavaScript with a same-origin signed proxy. The package supplies ES modules and TypeScript declarations. It has no React dependency.

Install the verified archive with `pnpm add ./allauth-js-1.2.0.tgz`. Mount the server SDK's `createAllAuthProxy` at `/api/allauth/*` or use the matching Next.js adapter. Keep the project proxy secret on your server.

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

## Pending sign-in tasks

Upgrade the signed application proxy with the browser client before enabling sign-in tasks. A successful sign-in or MFA request can return `sessionTaskRedirect: true`. The old session has been cleared. Keep the user in sign-in until the final step returns a matching session and user. Check `error` on every response. The optional `onSessionTaskRedirect` callback on `createAllAuthClient` fires when sign-in enters a pending task. It can be called without a task name following an HTTP redirect. Use `status()` to recover the current step.

1. Call `client.sessionTasks.status()` after a pending result or on a same-origin sign-in callback with `challenge=session-task`. Treat the URL only as a prompt to check the pending cookie. If the task expired, restart sign-in.
2. For `select-organization` render the supplied organisations. Use `status({ offset: 50 })` for the next page if `hasMore`. Call `selectOrganization({ organizationId })` on the same object with the selected ID. A new task may follow.
3. For `enroll-mfa` call `startMfa({ password })` when `passwordRequired` is true, otherwise `startMfa()`. Let the user enter the `totpURI` secret in their authenticator and save the one-time `backupCodes` privately. Keep them in memory only, out of logs, third-party QR services and analytics. Call `verifyMfa({ code })` with the six-digit authenticator code.
4. Offer `cancel()` to clear the pending sign-in. On `PASSWORD_RESET_REQUIRED` direct the user to password recovery.

## Additional email addresses

When profile email management is enabled, call `client.profileEmails.list()` for the primary address, verified contacts and `canPromote`. Secondary addresses are contacts only. Sign-in and account recovery use the primary. Address changes need a recent sign-in. The service rechecks eligibility when confirming a change.

Use `client.profileEmails.request({ action: "add", email })` for a new address or supply the address `id` and action `"remove"` or `"promote"` for an existing contact. A request ID alone does not confirm delivery or eligibility. Call `client.profileEmails.verify({ requestId, code })` with the new address's code for addition or the primary's code for removal. For promotion, include both `code` from the proposed address and `primaryCode` from the current primary. Refresh displayed account details after confirmation.

## Remembered devices and reverification

Use `client.sessionSecurity.devices({ offset: 0 })` to read up to 50 recognized browsers and remembered MFA devices. Follow `hasMore` with offsets in steps of 50. Before forgetting a device, check `reverification.fresh`. A stale session requires a new sign-in for method `"sign-in"`. Otherwise use `client.sessionSecurity.reverify({ password })` and include a new six-digit `code` for `"password-totp"`. Never save credentials or proof cookies in application storage.

After explicit confirmation call `client.sessionSecurity.forgetDevice({ id, kind })` or `forgetDevice({ all: true })` and refresh the list. If the server responds with `REVERIFICATION_REQUIRED`, fetch current requirements and ask the user to confirm again. Forgetting removes device recognition or MFA trust. Active sessions remain signed in.

## Phone registration and SMS verification

Use `client.phone.status()` to check availability. When `phoneSignUp` is enabled, apply the project's registration and terms controls first. Ask for a number with country code and send `client.phone.sendCode({ phone, purpose: "sign-up" })` with a fresh SMS challenge when required. Keep the returned `id` in memory for this sign-up.

1. Call `client.phone.confirmSignUp({ id, code })` with the SMS code. Check for `verified: true`.
2. Request a separate email code through `client.emailOtp.sendVerificationOtp({ email, type: "sign-in" })`.
3. Call `client.signUp.phone({ id, email, name, otp })` with the email code and a fresh registration challenge when required. Complete any pending sign-in tasks before proceeding.

When `smsSecondFactor` is on, hide standalone SMS sign-in. If `client.sessionTasks.status()` returns `verify-sms`, display only `suffix` and ask the user to enter their enrolled number. Call `client.phone.sendCode({ phone, purpose: "second-factor" })`, then `client.sessionTasks.verifySms({ id, code })` with its returned ID and the SMS code. Continue organisation selection or authenticator setup if requested. Keep phone numbers, verification codes and bot proofs out of logs.

## Keep organisation context per tab

Use `client.organization.forTab(organizationId)` with the ID from the current
page. The returned object supports `profile()`, `getMemberRole()`,
`hasPermission(permissions)`, `listMembers({ limit: 25 })`, `listTeams()`,
`listRoles()` and `listInvitations()`. Each call supplies the ID without
changing the session's active organisation. Check the actual resource and
permissions on your server before processing writes.
