<img src="apps/auth/public/brand/allauth-icon.png" alt="AllAuth logo" width="112" height="112">

# AllAuth Platform

AllAuth provides authentication, account security and organization management with separate development and production environments. Use managed AllAuth or run the platform on your own infrastructure. [AllAuth website](https://allauth.co) · [Hosted plans](https://allauth.co/pricing)

- **Connect an application.** AllAuth React SDK 2.3.0 includes the React provider, components and signed Next.js proxy. Existing apps can keep their pinned SDK. For other stacks, pair the [JavaScript client](https://allauth.co/releases/sdk-js-1-2-0) with the [TypeScript server SDK](https://allauth.co/releases/sdk-server-1-2-0). [Quickstart](https://allauth.co/sdk/quickstart) · [v2 upgrade guide](https://allauth.co/sdk/quickstart#upgrade) · [Immutable SDK release](https://github.com/allauth-co/allauth-sdk/releases/tag/v2.3.0)
- **Self-host AllAuth.** Run the service with Docker Compose, PostgreSQL and optional Caddy HTTPS. Self-hosted mode includes all features without a hosted subscription. [Self-hosting, backups and upgrades](docs/SELF_HOSTING.md)
- **Work on the platform.** The service lives in `apps/auth`. Its Dockerfile builds from the repository root. [Service overview](apps/auth/README.md) · [Contributing](CONTRIBUTING.md) · [Release requirements](apps/auth/RELEASING.md)

The platform source is available under the MIT license. AllAuth implements the project authentication engine, hosted sign-in UI and shared issuer. [MIT license](LICENSE.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Security reporting](SECURITY.md)
