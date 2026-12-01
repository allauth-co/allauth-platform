# AllAuth authentication features

The hosted and self-hosted services run the AllAuth project engine and shared issuer. The administrator Plugins page shows which features are available for the selected environment. The published SDK archives retain their original code and checksums. [SDK upgrade guide](./sdk/UI_UPGRADE.md)

| Feature | Availability and configuration |
| --- | --- |
| Accounts and sessions | Email/password and username sign-in, account switching, profile updates, session revocation and recovery use the selected realm. Existing signed sessions and supported imported password hashes remain valid. Guest accounts are available in project realms. |
| Email sign-in and recovery | Magic links, verification, recovery links and email codes require the selected environment’s configured sender. Password creation and reset use the Pwned Passwords range check. |
| MFA and passkeys | TOTP, backup codes and passkeys use the realm’s configured policy. WebAuthn requires a supported browser and matching relying-party ID and origin. |
| Social sign-in | Projects use their AllAuth broker or configured project provider. Google One Tap on the platform requires a registered JavaScript origin and Google credentials. |
| Wallet sign-in | AllAuth verifies the signed nonce, origin, domain, time and externally owned Ethereum address. |
| Organizations and administration | Users, memberships, invitations, teams and roles stay within their realm. Workspace management checks the live platform session and workspace membership. |
| OAuth and OIDC | The issuer handles managed clients, exact redirect URIs, PKCE, grants, token rotation, discovery, JWKS and scoped resources. Device authorization requires approval for that client. The device review page requires a recent verified login. |
| Agent authentication | Registered hosts and delegated agents use signed requests, inline public keys and replay checks. The capability catalog controls what an agent can request. |
| Enterprise SSO and SCIM | Organizations register and verify their provider and domain. Provisioning requires a configured SCIM secret and an authorized directory connection. Operators can rotate or revoke credentials. |
| API keys and transfer tokens | Scoped personal API keys and server-only session transfers use the selected realm. Browser integrations use the signed app proxy. |
| Audit and schema | Authorized administrators can read the API schema, security settings, audit logs and analytics for their permitted scope. |

The service uses a dedicated Stripe SDK for managed workspace subscriptions, Checkout and the Customer Portal. Self-hosted installations run independently of hosted billing. Tenant billing and conversion plugins, phone/SMS sign-in, captcha and popup integrations are inactive. [Commercial plans](../../docs/content/docs/integrations/allauth-commercial-plans.mdx)

The source check follows executable imports from application and operator entry points. PostgreSQL fixtures exercise current handlers against historical credentials. The image check verifies package removal, live session reads, workspace ownership and isolated project creation. [Source check](scripts/verify-auth-runtime.mjs) · [Container check](scripts/container-check.mjs)
