# AllAuth authentication features

Open **Features** in the administrator console to inspect the selected application environment. Platform administrators can also inspect platform services. The page reports saved settings, verified registrations and current allowances. An enabled row does not prove delivery to an external provider or a completed payment. Use the linked settings in the same environment to make changes.

## Launch readiness

Use **Setup guide → Check launch readiness** or open **Features**. Workspace owners and administrators can inspect an application. A platform administrator can open the platform view to inspect operator sign-in and organization SSO separately. Actions stay in the selected environment. Complete each review, refresh the page and repeat the checks in Production.

- Review application origins, saved DNS verification and TLS status for custom domains, password recovery email, sign-in methods, required MFA enrollment and support callbacks. Use exact HTTPS origins in Production.
- For enabled integrations, check local provider credentials, registered preview origins, SMS and challenge allowances, billing account mode and failed customer integration events. The checks use the current server keys to read stored credentials. The report contains no secret values.
- For SSO, verify each domain and review the local OIDC configuration or SAML certificate validity. Environments with more than 100 providers require manual review. Each active directory needs a verified provider binding, a configured SCIM hash secret and an active credential that has not expired.

Checks are read-only and do not contact providers. Test the real app with a non-administrator account and confirm sign-in, recovery, sign-out, each external callback and any enabled delivery or directory flow before launch. Test payments in the provider’s sandbox. The report never promotes settings or changes access.

## Accounts and sign-in

| Feature | Availability and configuration |
| --- | --- |
| User administration | Verified workspace owners and administrators manage their own application users. Platform actions require a platform administrator. |
| Organizations and teams | Manage membership, invitations, teams and roles in the selected realm. Creation can be restricted to administrators or disabled. |
| Two-factor authentication | Configure optional or required TOTP enrollment. Backup codes support recovery. Required MFA needs verified enrolled users. |
| Passkeys | WebAuthn requires a compatible device, HTTPS or localhost, and a matching relying party and origin. |
| Magic links and email codes | Both require the selected environment’s configured transactional sender. Confirm actual delivery with a test mailbox. |
| Usernames and guests | Username sign-in follows the password policy. Guest sign-in requires a project with public sign-up enabled. |
| Google One Tap | Configure Google credentials and a registered JavaScript origin for the platform. Projects use the broker or a direct provider. |
| Ethereum wallet sign-in | The verifier checks an externally owned account’s signature, nonce, origin, domain and time. Contract wallets and ENS resolution are outside this flow. |
| Multiple accounts and last sign-in method | Device sessions support switching and revocation. A browser cookie stores a public method hint for 30 days after supported sign-ins. It grants no access. |
| Compromised passwords | Password creation and replacement use the Pwned Passwords range API with a padded hash-prefix request. An unavailable service blocks the change. |
| Localized errors | Supported error codes use the preferred available language in Accept-Language and retain the original message. |
| SMS sign-in | Configure Twilio Verify in the deployment, enable SMS in the selected environment and verify a phone number in account security. Hosted usage requires available deployment and workspace allowance. |
| Bot challenges | Configure Cloudflare Turnstile credentials and approved origins, then enable challenges. Clients must render the site challenge for registration and SMS requests. |

See [SMS sign-in and bot challenges](../../docs/content/docs/integrations/allauth-managed-services.mdx) for operator setup and [managed OAuth](../../docs/content/docs/integrations/allauth-managed-oauth.mdx) for provider callbacks and clients.

## Identity, directory and server access

| Feature | Availability and configuration |
| --- | --- |
| Enterprise sign-in and provisioning | Organizations verify a provider domain and configure OIDC or SAML. SCIM also requires a configured hash secret, an active connection and an unexpired credential. Rotate and revoke credentials in the directory console. |
| Personal API keys and JWT signing | Scope API keys to their operations. The issuer signs tokens for approved resources. Keys cannot create browser or administrator sessions. |
| Server session tokens and one-time tokens | Only signed bearer sessions are accepted on eligible server routes. One-time transfers are generated server-side, expire after one minute and never set browser cookies. |
| OAuth and OpenID Connect | Register exact redirects, use PKCE and approve grants. Device sign-in requires an approved client grant and recent verified browser approval. |
| External providers, preview callbacks and popups | Configure an OIDC provider under Integrations or Managed services. Select registered preview origins only in Development. A popup-capable client can fall back to the same tab. |
| Client metadata discovery | Inspect and explicitly approve client documents. Refresh to review changes or disable to revoke new grants and saved authorizations. |
| Agent authentication | Delegated registration, inline public keys and replay checks are available. The current capability catalog exposes no executable actions. |
| Management MCP | Use a verified platform account with device authorization. Workspace membership controls project access. |
| API schema | Administrators can read the selected realm’s JSON schema. Interactive documentation is disabled. |

## Customer billing and conversion tracking

[Customer subscriptions and attribution](../../docs/content/docs/integrations/allauth-tenant-billing.mdx) covers Stripe, Polar, Autumn, Creem, Commet, Chargebee and Dub. Choose one subscription provider per application environment. Enable Dub independently for consenting verified sign-ups. Subscription management, signed server usage and webhook processing require the matching application credentials and worker. AllAuth workspace subscriptions use their own [commercial plan configuration](../../docs/content/docs/integrations/allauth-commercial-plans.mdx).

## Development-only testing utilities

The local fixtures include a virtual passkey authenticator in `lib/testing/virtual-passkey.ts` and disposable PostgreSQL cleanup in `lib/testing/postgres-fixture.ts`. The service exposes no public fixture endpoint. From the platform repository root, run the scoped checks with the workspace dependencies installed.

```sh
pnpm exec vitest run --root apps/auth --config vitest.config.ts lib/features/helpers.test.ts lib/features/last-login-method.test.ts lib/tenant-billing/provider.test.ts sdk/tenant-billing.test.ts
```

The following checks require a disposable PostgreSQL fixture configured by the operator. They skip when the local fixture marker is absent. The provider transports use local mocks.

```sh
pnpm exec vitest run --root apps/auth --config vitest.config.ts lib/features/runtime-status.pg.test.ts lib/tenant-billing/tenant-billing.pg.test.ts
```

The [runtime source check](scripts/verify-auth-runtime.mjs) follows executable imports. The [container check](scripts/container-check.mjs) exercises deployment boundaries. Published SDK archives retain their original source and checksums. See the [SDK upgrade guide](./sdk/UI_UPGRADE.md).
