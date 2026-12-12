-- Opt-in project policy. No domains, memberships or role grants are created on upgrade.
DO $migration$
BEGIN
  IF current_schema() = 'public' THEN RETURN; END IF;

  CREATE TABLE "allauthOrganizationDomain" (
    domain text PRIMARY KEY CHECK (length(domain) BETWEEN 3 AND 253 AND domain = lower(domain)),
    "organizationId" text NOT NULL REFERENCES "organization"(id) ON DELETE CASCADE,
    "providerRow" text NOT NULL REFERENCES "ssoProvider"(id) ON DELETE CASCADE,
    mode text NOT NULL CHECK (mode IN ('invitation', 'suggestion')),
    UNIQUE ("organizationId",domain)
  );
  CREATE INDEX "allauthOrganizationDomain_provider" ON "allauthOrganizationDomain" ("providerRow");
  CREATE TABLE "allauthOrganizationRequest" (
    id uuid PRIMARY KEY,
    "organizationId" text NOT NULL,
    domain text NOT NULL,
    "userId" text NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    email text NOT NULL,
    "createdAt" timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE ("organizationId", "userId"),
    FOREIGN KEY ("organizationId",domain) REFERENCES "allauthOrganizationDomain"("organizationId",domain) ON DELETE CASCADE
  );
  CREATE INDEX "allauthOrganizationRequest_queue" ON "allauthOrganizationRequest" ("organizationId","createdAt",id);
  CREATE TABLE "allauthOrganizationExclusion" (
    "organizationId" text NOT NULL REFERENCES "organization"(id) ON DELETE CASCADE,
    "userId" text NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    PRIMARY KEY ("organizationId","userId")
  );
  CREATE INDEX "allauthOrganizationRequest_user" ON "allauthOrganizationRequest" ("userId");
  CREATE INDEX "allauthOrganizationExclusion_user" ON "allauthOrganizationExclusion" ("userId");
  -- Recover removals where retained legacy events identify the affected user.
  INSERT INTO "allauthOrganizationExclusion" ("organizationId","userId")
    SELECT DISTINCT o.id,u.id FROM "allauthEvent" e
      JOIN "organization" o ON o.id=e."organizationId"
      JOIN "user" u ON u.id=e."userId"
    WHERE e.type IN ('organization.member.removed','organization.member.left')
      AND e.outcome='success'
      AND NOT EXISTS (SELECT 1 FROM "member" m WHERE m."organizationId"=o.id AND m."userId"=u.id);

  -- A new proof always requires a new explicit opt-in. Old requests disappear with their policy.
  CREATE FUNCTION allauth_clear_organization_domain() RETURNS TRIGGER
    LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
    BEGIN
      EXECUTE format('DELETE FROM %I."allauthOrganizationDomain" WHERE "providerRow"=$1', TG_TABLE_SCHEMA) USING OLD.id;
      RETURN NEW;
    END;
    $body$;
  CREATE TRIGGER allauth_clear_organization_domain
    AFTER UPDATE OF "domainVerified", "organizationId", domain, "providerId" ON "ssoProvider"
    FOR EACH ROW WHEN (NEW."domainVerified" IS DISTINCT FROM TRUE OR NEW."organizationId" IS DISTINCT FROM OLD."organizationId"
      OR OLD.domain IS DISTINCT FROM NEW.domain OR OLD."providerId" IS DISTINCT FROM NEW."providerId")
    EXECUTE FUNCTION allauth_clear_organization_domain();

  -- Consent is tied to the original verified address even if it is later restored.
  CREATE FUNCTION allauth_clear_organization_requests() RETURNS TRIGGER
    LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
    BEGIN
      EXECUTE format('DELETE FROM %I."allauthOrganizationRequest" WHERE "userId"=$1', TG_TABLE_SCHEMA) USING OLD.id;
      RETURN NEW;
    END;
    $body$;
  CREATE TRIGGER allauth_clear_organization_requests
    AFTER UPDATE OF email, "emailVerified", banned, "directoryDisabled", "directoryManaged", "isAnonymous" ON "user"
    FOR EACH ROW WHEN (OLD.email IS DISTINCT FROM NEW.email OR NEW."emailVerified" IS DISTINCT FROM TRUE
      OR NEW.banned OR NEW."directoryDisabled" OR NEW."directoryManaged" OR NEW."isAnonymous")
    EXECUTE FUNCTION allauth_clear_organization_requests();

  -- Cover every membership writer, including console removals, exits and directory reconciliation.
  CREATE FUNCTION allauth_track_organization_membership() RETURNS TRIGGER
    LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
    BEGIN
      IF TG_OP = 'DELETE' THEN
        EXECUTE format('INSERT INTO %1$I."allauthOrganizationExclusion" ("organizationId","userId")
          SELECT o.id,u.id FROM %1$I."organization" o, %1$I."user" u WHERE o.id=$1 AND u.id=$2 ON CONFLICT DO NOTHING', TG_TABLE_SCHEMA)
          USING OLD."organizationId", OLD."userId";
        RETURN OLD;
      END IF;
      EXECUTE format('DELETE FROM %I."allauthOrganizationRequest" WHERE "organizationId"=$1 AND "userId"=$2', TG_TABLE_SCHEMA)
        USING NEW."organizationId", NEW."userId";
      RETURN NEW;
    END;
    $body$;
  CREATE TRIGGER allauth_track_organization_membership AFTER INSERT OR DELETE ON "member"
    FOR EACH ROW EXECUTE FUNCTION allauth_track_organization_membership();

  CREATE TABLE "allauthOrganizationRoleSet" (
    name text PRIMARY KEY,
    roles jsonb NOT NULL CHECK (jsonb_typeof(roles) = 'object')
  );
  CREATE TABLE "allauthOrganizationProfile" (
    "organizationId" text PRIMARY KEY REFERENCES "organization"(id) ON DELETE CASCADE,
    "roleSet" text REFERENCES "allauthOrganizationRoleSet"(name) ON DELETE RESTRICT,
    "publicMetadata" jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof("publicMetadata") = 'object'),
    "privateMetadata" jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof("privateMetadata") = 'object')
  );
  CREATE TABLE "allauthOrganizationRoleGrant" (
    "memberId" text PRIMARY KEY REFERENCES "member"(id) ON DELETE CASCADE,
    "roleSet" text NOT NULL REFERENCES "allauthOrganizationRoleSet"(name) ON DELETE RESTRICT,
    role text NOT NULL
  );
  CREATE INDEX "allauthOrganizationRoleGrant_set" ON "allauthOrganizationRoleGrant" ("roleSet");
END $migration$;
