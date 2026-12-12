# Self-host AllAuth

Run the complete AllAuth platform with Node.js, PostgreSQL and your own domain. Self-hosted mode includes all features without an AllAuth subscription or Stripe configuration. You operate the service and pay infrastructure and provider costs. The [platform repository](https://github.com/allauth-co/allauth-platform) contains the service, required packages, tests and deployment files used in this guide.

## Docker Compose with HTTPS

Use a server with Docker Engine, Docker Compose v2 and OpenSSL. Point a domain you control, such as `auth.example.com`, at that server. Allow inbound TCP ports 80 and 443 for Caddy’s certificates and HTTPS; UDP 443 is optional for HTTP/3. Keep PostgreSQL private.

For a fresh installation, start in the repository root. Preserve any existing configuration.

```sh
umask 077
cp -n deploy/self-host/.env.example .env.self-host
openssl rand -hex 32
openssl rand -hex 32
openssl rand -hex 32
```

For a new installation, put the three generated values in `POSTGRES_PASSWORD`, `ALLAUTH_AUTH_SECRET` and `SCIM_CREDENTIAL_HASH_SECRET`, respectively. Use a URL-safe database password such as hexadecimal. Set `ALLAUTH_DOMAIN` to your real hostname. The template derives `ALLAUTH_AUTH_URL` from it. Set your application name and email sender. `.env.self-host` is excluded from Git. Restrict access to this file and retain a secure copy with your recovery material.

```sh
docker compose --env-file .env.self-host -f compose.self-host.yml config --quiet
docker compose --env-file .env.self-host -f compose.self-host.yml up --build --wait auth
docker compose --env-file .env.self-host -f compose.self-host.yml ps
```

The app waits for PostgreSQL, runs versioned migrations and starts on loopback port 3002 by default. The database has no public host port. Keep any public proxy offline until you create the first administrator. Check `http://127.0.0.1:3002/api/health` from the server. For startup failures, inspect `docker compose --env-file .env.self-host -f compose.self-host.yml logs --tail 100 auth`.

An existing reverse proxy can replace the optional Caddy profile. It must terminate HTTPS for the exact hostname and supply a verified client IP rather than trusting client-supplied forwarding headers. Keep `ALLAUTH_AUTH_URL`, trusted origins and the passkey RP ID consistent. Do not expose the loopback app port directly as an HTTP production login endpoint.

Existing installations can retain their current `.env.self-host`. Compose reads `BETTER_AUTH_SECRET` and `BETTER_AUTH_URL` when the corresponding AllAuth settings are absent. If you rename either setting, copy its existing value exactly. The signing secret protects existing cookies and stored credentials, and the public origin is part of OAuth redirects and passkey registrations.

## Create the first administrator

Do this before anyone creates an account. Initialisation requires explicit `self-hosted` mode and an empty, migrated user directory. It creates one verified administrator with a native password hash; it cannot overwrite accounts or reset passwords. It does not require an email provider.

In Bash or Zsh, enter a 12–128 character password at the hidden prompt. Replace the email and name. Pass the password only to this one-off container rather than storing it in the env file:

```sh
printf 'Initial administrator password: '
read -r -s ALLAUTH_INITIAL_ADMIN_PASSWORD
export ALLAUTH_INITIAL_ADMIN_PASSWORD
docker compose --env-file .env.self-host -f compose.self-host.yml run --rm --no-deps \
  -e ALLAUTH_INITIAL_ADMIN_EMAIL=operator@example.com \
  -e ALLAUTH_INITIAL_ADMIN_NAME=Operator \
  -e ALLAUTH_INITIAL_ADMIN_PASSWORD \
  auth node scripts/self-host/bootstrap.mjs
unset ALLAUTH_INITIAL_ADMIN_PASSWORD
```

After successful initialisation, start Caddy if you are using the included HTTPS profile.

```sh
docker compose --env-file .env.self-host -f compose.self-host.yml --profile https up -d
```

Caddy obtains a certificate and forwards the verified client address using `X-Real-IP`. Check `https://auth.example.com/api/health` using your hostname. Sign in at your auth domain, enable MFA and configure email. Initialisation refuses to run if users exist. For an existing directory, use `db:bootstrap-admin` from an installed source checkout to promote an existing verified, active account.

## Email, OAuth and optional services

Set `EMAIL_PROVIDER=resend`, `RESEND_API_KEY` and a verified-domain `EMAIL_FROM` to enable the included Resend transport. `EMAIL_FROM_NAME` is optional. This shared configuration serves platform email and projects without their own transport. Existing per-project overrides stay separate. Cloudflare email is also supported with its own credentials.

Without a sender, first-administrator creation works, but verification, recovery, magic-link, OTP and invitation email delivery does not. Verify an actual test message before relying on those flows.

SMS verification and bot challenges are off by default. Follow the [managed services setup](content/docs/integrations/allauth-managed-services.mdx) to configure your own Twilio Verify service and Cloudflare Turnstile keys in `.env.self-host`. Register every browser hostname with Turnstile and confirm that your sign-up and SMS forms can complete the challenge before enabling it. Recreate the `auth` container after changing these settings. Enable each service separately for the environments that need it.

For [optional sign-in location monitoring](content/docs/integrations/allauth-self-hosting.mdx#optional-sign-in-location-monitoring), mount a directory containing your GeoLite2-City or GeoIP2-City database read-only on the `auth` service. For example, add `/srv/allauth/geoip:/geoip:ro` to `services.auth.volumes` in your Compose configuration. Give the container's `node` user read access and set `ALLAUTH_GEOIP_DATABASE=/geoip/GeoLite2-City.mmdb` in `.env.self-host` using the actual filename. Recreate the container and enable alerts for each desired environment. The monitor uses local lookups and never blocks sign-in.

OAuth is optional. Register providers using your domains and keep credentials server-side. Platform Google uses `https://auth.example.com/api/auth/callback/google` with your hostname. Each application environment’s console setup guide supplies its own exact callbacks. Follow the [Apple](content/docs/integrations/allauth-tenant-apple.mdx) and [Microsoft](content/docs/integrations/allauth-tenant-microsoft.mdx) guides for environment-specific settings. Never reuse hosted AllAuth’s credentials or callbacks.

Without `ALLAUTH_HOSTING_BASE_DOMAIN`, new self-hosted application brokers use the registered application proxies. The Domains page shows direct access. Set a base domain you control only when you operate the matching account and frontend API gateway. An upgrade leaves existing client registrations unchanged. Review and [reconcile each existing environment’s callback list](content/docs/integrations/allauth-project-origins.mdx) before relying on the new defaults.

Branding uploads, owned avatars and customer custom-domain routing require their separately configured storage and gateways. They are optional and are not provisioned by Compose. Use your own resources; do not point a self-hosted instance at AllAuth’s hosted buckets or gateways. SSO and SCIM need the organization’s verified domain and configured identity provider.

## Connect an application

Create a workspace and application in your instance. The environment’s setup guide supplies the project slug, proxy secret, application origin and callbacks. Keep the proxy secret on your application server. Point the React SDK’s Next.js proxy at your instance:

```ts
import { createAllAuthProxy } from "@allauth/react/next";

const proxy = createAllAuthProxy({
  project: process.env.ALLAUTH_PROJECT!,
  proxySecret: process.env.ALLAUTH_PROXY_SECRET!,
  appOrigin: "https://app.example.com",
  allauthURL: "https://auth.example.com",
});
export const GET = proxy;
export const POST = proxy;
```

Use the documented catch-all route and matching provider and components. The browser talks to your application’s same-origin proxy. Follow the SDK v2 route and component examples with your instance URL. [React SDK quickstart](https://allauth.co/sdk/quickstart) · [Upgrade from v1](https://allauth.co/sdk/quickstart#upgrade)

Changing the auth origin requires reviewing callbacks, cookies and passkey RP IDs and does not transfer accounts or sessions automatically.

## Backups and recovery

Back up the entire PostgreSQL database, including `public` and every application schema. Save `.env.self-host`, separately managed keys and asset storage alongside the backup in secure storage. Keep an encrypted off-host copy. Record the source revision, running image digest, UTC time and recovery point. A running database can accept writes after the dump snapshot, so plan how to preserve later changes before restoring.

```sh
umask 077
mkdir -p output/self-host-backups
backupFile="$(mktemp "output/self-host-backups/allauth-$(date -u +%Y%m%dT%H%M%SZ).XXXXXXXX")"
docker compose --env-file .env.self-host -f compose.self-host.yml exec -T postgres \
  pg_dump -U allauth -d allauth -Fc > "$backupFile" &&
docker compose --env-file .env.self-host -f compose.self-host.yml exec -T postgres \
  pg_restore --list < "$backupFile" > /dev/null &&
printf 'Archive written to %s\n' "$backupFile"
```

Only use an archive after the dump and listing both complete successfully. Restore a trusted archive into a fresh recovery-check database. The example uses a distinct name and stops if database creation fails.

```sh
docker compose --env-file .env.self-host -f compose.self-host.yml exec -T postgres \
  createdb -U allauth -T template0 allauth_restorecheck &&
docker compose --env-file .env.self-host -f compose.self-host.yml exec -T postgres \
  pg_restore -U allauth -d allauth_restorecheck --exit-on-error --single-transaction < "$backupFile"
```

Use a fresh name for later checks. Before connecting a rehearsal service, isolate it from external networks, including customer webhook destinations. Restoring an outbox can replay pending deliveries. Use an isolated test origin and the matching signing keys. Check migrations and writer selection, sign-in with a synthetic account, workspace ownership, existing sessions and both application environments. Keep the running database untouched. Remove only recovery-check resources once verified.

For a disposable drill without customer data, build a local image from the repository root and run the packaged checks. The script creates its own PostgreSQL container, restores the generated archive into a second database, reruns migrations and verifies a signed session against the recovered service.

```sh
docker build -f apps/auth/Dockerfile -t allauth-auth:recovery .
node apps/auth/scripts/container-check.mjs allauth-auth:recovery
```

## Upgrades and rollback

1. Record the running source revision/image; take a verified backup and secure env/key copy.
2. Review release notes and compatibility requirements. Build and test the selected revision against an isolated restored database.
3. Rebuild with `docker compose --env-file .env.self-host -f compose.self-host.yml --profile https up --build -d`. Startup applies pending migrations and verifies existing SQL checksums.
4. Check health, administrator sign-in, a connected app, MFA, invitations and configured email delivery. Keep the previous image and recovery material until verified.

Do not edit applied SQL or invent destructive down-migrations. Reverting an image does not reverse database changes. Rollback requiring an older schema needs a coordinated restore of the matching database, configuration and app revision, accounting for writes since backup. Do not use `docker compose down -v` for routine upgrades; it removes persistent volumes.

### Upgrading to sign-in tasks and trusted devices

Use the supplied migration files from 040 through 051. File numbers have gaps. Do not create extra ledger entries.

1. Schedule the backfill on a restored copy to measure its duration. Migration 042 reserves normalized primary mailboxes in every project. It holds a write lock on the user table while it counts existing addresses and keeps existing mixed-case records intact.
2. Pause project creation during the switch. Let the new service finish migration and confirm the `allauthMigrations` ledger in the public schema and every project. Check for 040, 042, 045, 046, 047, 049, 050 and 051 in each. The public schema also records 043 for subscription reporting. A healthy public endpoint alone cannot confirm every project.
3. Update all replicas and the application proxy before enabling new settings. Test an existing session, a new sign-in, the required steps, recovery and sign-out in Development. Use full-page provider redirects for accounts that may need MFA.
4. Before a downgrade, stop issuing task approvals, signed machine tokens and cross-domain transfer codes. Drain outstanding proofs, resolve required password resets and remove unsupported policy settings with the compatible service. Older writers can miss required steps or reject newer settings. If the retained image cannot preserve the configured restrictions, keep the compatible service in place until you can perform a coordinated restore.

### Upgrading an installation that still uses the previous authentication writer

Fresh installations activate the AllAuth issuer in the database migration. Creating an application activates its own AllAuth writer in the same transaction as its schema and broker. Existing installations retain each recorded writer and revision when migrations run. Projects with an empty Agent directory and no live replay records can create hosts after migration. AllAuth records that eligibility for the active writer revision. Projects with existing Agent records use the replay bridge and approval during cutover and rollback.

1. Run the upgrade against an isolated restore first. Keep the last running image and its configuration available. During the live switch, drain incoming traffic and stop all older app replicas. Run PostgreSQL and the new auth service with the existing database, secrets, hostnames and origin.
2. Run `node scripts/auth-engine-inventory.mjs` in the auth container to see the writer and required preparation revision for every realm. For an unenrolled production or ordinary development project, use `node scripts/project-engine-writer.mjs register-production PROJECT_ID WORKSPACE_ID` or `register-development`. The registry lists each workspace ID in the console. Protected platform-workspace development uses the internal selection. Follow the application-specific instructions for stored Agent or encrypted SAML configurations. [Project writer registration and compatibility](../apps/auth/docs/allauth-engine-migration.md)
3. Put the exact existing project IDs and required preparation revisions in the appropriate `ALLAUTH_PROJECT_ENGINE_PRODUCTION_REVISIONS` and `ALLAUTH_PROJECT_ENGINE_DEVELOPMENT_REVISIONS` JSON maps in `.env.self-host`. For protected development realms, use the separate `ALLAUTH_PROJECT_ENGINE_PROTECTED_REVISIONS` JSON map. Each mapped protected realm uses its own entry in `ALLAUTH_PROJECT_ENGINE_PROTECTED_SAML_APPROVALS`, `ALLAUTH_PROJECT_ENGINE_PROTECTED_AGENT_BRIDGE_IDS` and `ALLAUTH_PROJECT_ENGINE_PROTECTED_AGENT_REPLAY_APPROVALS` when these capabilities require approval. The original single protected realm can also use `ALLAUTH_PROJECT_ENGINE_INTERNAL_ID` and `ALLAUTH_PROJECT_ENGINE_INTERNAL_PREPARE_REVISION`. Recreate the auth container so it reads these settings. On its private listener, `GET /api/health?prepare=allauth` must return `{"status":"prepared"}`. This check opens each candidate against its actual project configuration without serving credentials through an unselected writer.
4. Use `node scripts/project-engine-writer.mjs --project PROJECT_ID switch legacy REVISION allauth` for production, `--development PROJECT_ID` for ordinary development, or `--protected PROJECT_ID` for a mapped protected project. Omit the scope arguments for the original single protected selection. For a legacy platform issuer use `node scripts/platform-issuer-writer.mjs switch legacy REVISION allauth`. Use the revision just reported for each realm. Re-running inventory shows the completed switches if an operation stops partway.
5. Run `node scripts/auth-engine-inventory.mjs --require-allauth-writers` and check the default `GET /api/health` returns `{"status":"ok"}`. Exercise the account, application, MFA and configured provider journeys from the upgrade checklist before restoring traffic.
6. For a writer rollback, drain traffic, switch the affected writers back with the current revision and start the retained compatible image. Keep the registered bindings and keys. The AllAuth-only image stops accepting traffic for a realm whose database selects the previous writer. A later reactivation uses the new preparation revision.

## Develop from source

Use the repository’s Node version and pnpm 11.1.1. From the root:

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm --dir apps/auth install --frozen-lockfile
```

Copy `apps/auth/.env.example` to its ignored `.env.local`. Set an isolated PostgreSQL URL, independent secrets, `ALLAUTH_DEPLOYMENT_MODE=self-hosted`, `AUTH_RUNTIME=node`, and an exact loopback `ALLAUTH_AUTH_URL`, such as `http://localhost:3002`. Set `ALLAUTH_AUTH_SECRET` to a new random value for the local instance. Existing deployments can keep the `BETTER_AUTH_URL` and `BETTER_AUTH_SECRET` aliases and their existing values. Use the same trusted origin and `localhost` passkey RP ID. HTTP is loopback development only; deployed authentication requires HTTPS.

```sh
pnpm --dir apps/auth run db:migrate
AUTH_RUNTIME=node pnpm --dir apps/auth exec next dev -H localhost -p 3002
```

See [contributing](../CONTRIBUTING.md) for focused tests, typechecks and release gates. Self-hosting does not include an enterprise support or uptime commitment.
