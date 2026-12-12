# @allauth/server

Use a trusted server or worker to read live AllAuth sessions, enforce organization permissions, manage application-owned organizations, query the project directory and verify identity webhooks. The SDK uses Fetch and Web Crypto and has no runtime dependencies.

Install the verified `allauth-server-1.1.0.tgz` archive with `pnpm add ./allauth-server-1.1.0.tgz`. Keep the SDK and credentials in server-only modules. Use the exact project slug and corresponding credentials for the selected environment.

## Mount the browser proxy

```ts
import { createAllAuthProxy } from "@allauth/server"

const proxy = createAllAuthProxy({
  project: "example-development",
  appOrigin: "https://app.example.com",
  proxySecret: secrets.proxySecret,
})

export async function handleRequest(request: Request) {
  return proxy(request)
}
```

Mount this handler on `/api/allauth/*` on the registered app origin, forwarding the original Fetch request. Return its response with separate `Set-Cookie` fields intact. A custom `basePath` must match the browser client. In-app broker MFA requires the default path. The proxy allows browser authentication operations only. Backend keys stay outside this handler.

## Guard a request

```ts
import { createAllAuthServer, isAllAuthServerError } from "@allauth/server"

const auth = createAllAuthServer({
  project: "example-development",
  appOrigin: "https://app.example.com",
  proxySecret: secrets.proxySecret,
})

export async function GET(request: Request) {
  const headers = new Headers({ "cache-control": "no-store" })
  try {
    const viewer = await auth.requireSession(request, {
      responseHeaders: headers,
      requireVerifiedEmail: true,
    })
    await auth.requirePermission(request, {
      organizationId: "organization-from-the-protected-resource",
      permissions: { member: ["create"] },
    })
    return Response.json({ userId: viewer.user.id }, { headers })
  } catch (error) {
    if (!isAllAuthServerError(error)) throw error
    if (error.retryAfter) headers.set("retry-after", error.retryAfter)
    return Response.json({ code: error.code }, { status: error.status, headers })
  }
}
```

Use the registering application's signed proxy for browser sign-in. The request must carry its project cookies. Configure `allauthURL` for a self-hosted AllAuth origin. Both origins require HTTPS except on HTTP loopback in development.

- `getSession(request)` returns a projected identity or `null`. Without `responseHeaders` the SDK asks the service to skip refresh. Supply a fresh outgoing `Headers` object to handle refresh and cookie deletion. Return those headers even on refusal.
- `requireSession` rejects missing, guest and impersonated sessions. Allow the latter two only by explicitly passing `allowAnonymous` or `allowImpersonation`. Email verification is a separate option.
- `hasPermission` reads a live permission decision. `requirePermission` throws on denial. Both require the target organization ID. Errors including missing membership, throttling and outages throw. Enforce your application's own authorization and CSRF protections for writes.
- Handle 429 and 503 separately from signed-out users. There are no automatic retries or cached authentication results.

## Backend credentials

Provide `directoryKey` for `directory:read` and a separate `organizationsKey` for `organizations:manage`. Workers can omit proxy configuration if they only call backend methods.

```ts
const backend = createAllAuthServer({
  project: "example-development",
  directoryKey: secrets.directoryKey,
  organizationsKey: secrets.organizationsKey,
})

const page = await backend.directory.members({ userId, organizationId })
const organization = await backend.managedOrganizations.get(organizationId)
```

The `directory` methods are `users`, `organizations`, `members` and `roles`. Read all pages using `limit`, `offset` and `total` before reconciling a local projection. Managed organization methods are `create`, `get`, `update`, `listInvitations`, `invite`, `revokeInvite`, `setMemberRole`, `removeMember` and `transferOwner`. Derive the acting user from trusted server state and authorize the action before calling the SDK. Only authorized operators may use the separate second argument `{ operator: true }`.

## Verify a webhook

```ts
import { verifyWebhook } from "@allauth/server"

const delivery = await verifyWebhook(request, secrets.webhookSecret)
```

Pass the untouched POST request and the endpoint's signing secret. Verification consumes the raw body, authenticates the delivery ID, timestamp and payload, and rejects signatures outside a five-minute window. Store `delivery.deliveryId` atomically with your processing result to handle retries. The event ID is `delivery.id`. Recheck current state before granting access based on a delayed event.

## Server-to-server access

Use a separate machine key in each service. In the administration console, enable machines in the project environment and grant the sending machine access to the receiving machine with the required scopes. Keep the receiver's ID in trusted application configuration.

```ts
import { createAllAuthServer } from "@allauth/server"

const access = { audience: reportsMachineId, scopes: ["reports:read"] }
const sender = createAllAuthServer({ project, machineKey: workerSecret })
const issued = await sender.machines.issue({ ...access, expiresInSeconds: 60 })

// In the receiving service, verify the token from the incoming bearer header.
const receiver = createAllAuthServer({ project, machineKey: reportsSecret })
const identity = await receiver.machines.verify({ ...access, token: issued.token })
await sender.machines.revoke({ id: issued.id })
```

Use `receiver.machines.verifyOrganizationKey({ ...access, key, organizationId })` for an organisation-owned key. Resolve the organisation ID from the protected resource and require the scopes for the operation. Reject access on errors, including service outages. Keep credentials out of browser code, logs and query strings. Verification checks the live grant on every call and does not establish a user session.

## Check customer subscriptions

Supply `billingKey` from the environment's billing usage settings. Resolve the user or organisation from authenticated resources and check membership first. The usage key covers all subjects in that project.

```ts
const { billing } = createAllAuthServer({ project, billingKey })
const allowed = await billing.guard(
  { organizationId },
  { plan: "team", entitlement: "reports", minimumSeats: 3 },
)
```

Every supplied requirement must pass. Treat errors as unavailable access. For one provider feature use `billing.check(subject, feature)`. The browser's status display is advisory.

For enabled metered providers, `billing.usage(subject, { feature, value, idempotencyKey })` reports a positive increment. Commet also supports `billing.seats(subject, event)` for an absolute quantity including zero. Both can affect charges. Reuse the same key only for an identical event. A queue acknowledgement does not confirm provider processing.

## Profile, sign-in and device routes

Deploy `createAllAuthProxy` on the same origin as the app before enabling these controls. Keep the project secret on the server. The browser calls `GET profile/emails` or same-origin JSON `POST` routes under `profile/emails/{request,verify}`, `session-tasks/{status,select-organization,start-mfa,verify-mfa,cancel}` and `session/{devices,forget-device,reverify}`. These routes reject query parameters and bearer credentials.

Forward the proxy response and project cookies intact. A `.session_task` HTTP-only cookie represents pending sign-in. It cannot authorize account access. A `.reverified` HTTP-only cookie is a short-lived proof scoped to an existing session. Check the current session on protected routes and preserve `Cache-Control: no-store`. Keep passwords, enrollment details, backup codes and email verification codes out of logs. For browser callbacks, route `/sign-in?challenge=session-task` to your app's sign-in screen and have the browser read task status.

The same signed proxy also accepts JSON `POST` requests to `phone-number/confirm-sign-up`, `sign-up/phone-number` and `session-tasks/verify-sms`. Preserve the project-scoped `.phone_signup` HTTP-only cookie between steps. The proxy forwards `x-allauth-challenge` for `phone-number/send-otp` and `sign-up/phone-number` using the corresponding SMS and registration challenges. Phone verification alone does not complete sign-up.

## Protect an MCP server

Register the exact HTTPS resource URI and link a confidential client using
`client_secret_basic` for introspection. Allow only known OAuth client IDs,
require user consent and request a resource-bound grant using authorization
code with PKCE. Copy the exact issuer from discovery. For a platform issuer
use the bare origin. For a project issuer include its auth path.

```ts
import { createAllAuthMcpResource } from "@allauth/server";

const tools = createAllAuthMcpResource({
  issuer: "https://allauth.co",
  resource: "https://tools.example.com/mcp",
  clientId: resourceClientId,
  clientSecret: resourceSecret,
  allowedClients: [registeredCallerId],
  scopes: ["profile", "email"],
});

// Public GET /.well-known/oauth-protected-resource/mcp
export const discovery = () => tools.metadata();

export async function readProfile(request: Request) {
  const access = await tools.authorize(request, ["profile"]);
  if (!access.ok) return access.response;
  return loadProfileForUser(access.subject);
}
```

Mount discovery at `tools.metadataUrl`. For every private tool, choose the
required scopes on the server and check access to the specific records using
the verified subject. The helper accepts only a bearer access token in the
Authorization header on the exact resource URL. It checks the issuer, client,
audience, active user session, expiry and scopes with live introspection.
Proof-bound tokens require a separate verifier. An absent or invalid grant
returns 401. Insufficient scopes return 403 with a challenge. A service failure
returns 503. Never forward tokens to tools or put them in logs.

This helper works with existing registrations. Supply your own MCP transport,
origin checks and tool handlers. Keep management sessions and the local
AllAuth console MCP client separate.

## Share a session across trusted apps

To opt in, register both HTTPS origins in the same project and configure both
server proxies with the same project secret and the following option. Leave
the proxy mounted at `/api/allauth`.

```ts
const satellite = {
  primaryOrigin: "https://app.example.com",
  satelliteOrigins: ["https://reports.example.org"],
  returnPath: "/home",
};
```

On a signed-out satellite, offer a form that posts to
`/api/allauth/satellite/start` from that same origin. The user must already
have a current verified session on the primary host. The browser returns
with a one-time code bound to an HTTP-only cookie. Exclude the transfer
routes from caching, request logging and login redirects. All participating
apps trust each other and use the same session. Check access on the server
for each protected action. Revocation takes effect at the next server check.
