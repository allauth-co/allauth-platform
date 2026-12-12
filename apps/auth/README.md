# AllAuth platform service

AllAuth provides managed and self-hosted authentication, account security and organization management. The service lives in `apps/auth` and supports separate development and production environments.

The platform source is available under the MIT license. The SDKs are published separately as versioned GitHub releases and downloadable archives. [MIT license](../../LICENSE.md) · [Third-party notices](../../THIRD_PARTY_NOTICES.md) · [SDK releases](https://github.com/allauth-co/allauth-sdk/releases)

- [Self-hosting and recovery](../../docs/SELF_HOSTING.md)
- [Hosted plans](https://allauth.co/pricing)
- [React SDK v2 quickstart](https://allauth.co/sdk/quickstart) and [upgrade guide](https://allauth.co/sdk/quickstart#upgrade)
- [Release requirements](RELEASING.md)
- [Contributing](../../CONTRIBUTING.md) and [security reporting](../../SECURITY.md)

## Run your own instance

The included Docker Compose stack supplies PostgreSQL, a Node service and optional Caddy HTTPS. Self-hosted mode enables all features without Stripe or an AllAuth subscription. You operate hosting, backups and updates and configure your email/OAuth/storage providers. Follow the [self-hosting guide](../../docs/SELF_HOSTING.md) for first-administrator creation and exact commands.

## Hosted plans

Free includes AllAuth attribution, up to 20 members per application end-user organization and five support impersonations per workspace per UTC calendar month. Pro is $9.99 USD per workspace per month plus applicable tax and removes attribution and those quotas, subject to fair use. A workspace covers its applications and Development/Production environments. Console teammates and application end-user organizations are different memberships.

## Authentication architecture

[AllAuth React SDK 2.1.0](https://github.com/allauth-co/allauth-sdk/releases/tag/v2.1.0) includes the client, components and signed Next.js proxy. It has no Better Auth dependencies. Customers choose when to upgrade their applications. [Integration guide](INTEGRATION.md) · [Release notes](https://allauth.co/releases/sdk-2-1-0) · [JavaScript client](../../docs/content/docs/integrations/allauth-js-sdk.mdx) · [TypeScript server SDK](../../docs/content/docs/integrations/allauth-server-sdk.mdx)

The platform and self-hosted server use AllAuth for project authentication, hosted sign-in and the shared OAuth/OIDC issuer. A database writer lease keeps concurrent requests on the admitted revision. Previously issued sessions, credentials and installed SDKs retain their wire formats. Historical implementations run in development fixtures for migration comparisons. [Engine interface](lib/auth-engine.ts) · [Platform issuer](lib/platform-issuer.ts) · [Provider inventory](PLUGINS.md) · [Self-hosted upgrades](../../docs/SELF_HOSTING.md)

## Source development

Use pnpm. The production image builds from the service workspace and its frozen lockfile. Local development also installs and builds the root packages for historical compatibility tests. The [self-hosting guide](../../docs/SELF_HOSTING.md#develop-from-source) describes local configuration. The service uses isolated PostgreSQL; public product pages render independently of account sessions.

```sh
pnpm --dir apps/auth typecheck
pnpm exec vitest run --root apps/auth --config vitest.config.ts lib/commercial/public-pages.test.ts lib/console/workspace-billing-render.test.ts
pnpm --dir apps/auth build
```

Database changes use ordered SQL files in `migrations/` and `pnpm --dir apps/auth db:migrate`. Run focused tests appropriate to each change. The SDK follows the immutable archive, version, checksum and notification requirements in `RELEASING.md`; existing integrations must remain compatible.
