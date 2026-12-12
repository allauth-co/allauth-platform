-- Application-managed organizations are opt-in and scoped to this realm.
CREATE TABLE IF NOT EXISTS "allauthManagedOrganization" (
  "organizationId" TEXT PRIMARY KEY REFERENCES "organization"(id) ON DELETE CASCADE,
  "externalId" TEXT NOT NULL UNIQUE CHECK (length("externalId") BETWEEN 1 AND 160),
  "initialOwnerId" TEXT NOT NULL,
  "joinPolicy" TEXT NOT NULL CHECK ("joinPolicy" IN ('restricted', 'open')),
  "createdAt" TIMESTAMPTZ NOT NULL DEFAULT now(),
  "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS "allauthManagedOrganizationExclusion" (
  "organizationId" TEXT NOT NULL REFERENCES "allauthManagedOrganization"("organizationId") ON DELETE CASCADE,
  "userId" TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  PRIMARY KEY ("organizationId", "userId")
);

-- Keep alternate organization writers from granting memberships or changing a
-- managed record outside the application, including Enterprise auto-enrolment.
CREATE FUNCTION allauth_guard_managed_organization_write() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog AS $guard$
DECLARE
  target_id TEXT;
  managed BOOLEAN;
BEGIN
  IF TG_TABLE_NAME = 'organization' THEN
    target_id := OLD.id;
  ELSE
    target_id := NEW."organizationId";
  END IF;
  IF current_setting('allauth.managed_organization_write', true) IS DISTINCT FROM target_id THEN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I."allauthManagedOrganization" WHERE "organizationId" = $1)', TG_TABLE_SCHEMA)
      INTO managed USING target_id;
    IF managed THEN
      RAISE EXCEPTION USING ERRCODE = 'PAA02', MESSAGE = 'Managed organization requires its application writer';
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$guard$;

CREATE TRIGGER allauth_guard_managed_organization_record
  BEFORE UPDATE OR DELETE ON "organization"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_write();
CREATE TRIGGER allauth_guard_managed_organization_member
  BEFORE INSERT OR UPDATE OF "organizationId", role ON "member"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_write();

CREATE FUNCTION allauth_guard_managed_organization_enterprise() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog AS $guard$
DECLARE
  target_id TEXT;
  managed BOOLEAN;
BEGIN
  IF TG_TABLE_NAME IN ('scimManagedConnection', 'scimConnectionBinding') THEN
    IF NEW."provisioningDomainId" NOT LIKE 'organization:%' THEN RETURN NEW; END IF;
    target_id := substr(NEW."provisioningDomainId", length('organization:') + 1);
  ELSE
    target_id := NEW."organizationId";
  END IF;
  IF target_id IS NOT NULL THEN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I."allauthManagedOrganization" WHERE "organizationId" = $1)', TG_TABLE_SCHEMA)
      INTO managed USING target_id;
    IF managed THEN
      RAISE EXCEPTION USING ERRCODE = 'PAA02', MESSAGE = 'Managed organization cannot have an independent directory';
    END IF;
  END IF;
  RETURN NEW;
END;
$guard$;

CREATE TRIGGER allauth_guard_managed_organization_sso
  BEFORE INSERT OR UPDATE OF "organizationId" ON "ssoProvider"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_enterprise();
CREATE TRIGGER allauth_guard_managed_organization_directory
  BEFORE INSERT OR UPDATE OF "organizationId" ON "allauthDirectory"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_enterprise();
CREATE TRIGGER allauth_guard_managed_organization_scim_connection
  BEFORE INSERT OR UPDATE OF "provisioningDomainId" ON "scimManagedConnection"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_enterprise();
CREATE TRIGGER allauth_guard_managed_organization_scim_binding
  BEFORE INSERT OR UPDATE OF "provisioningDomainId" ON "scimConnectionBinding"
  FOR EACH ROW EXECUTE FUNCTION allauth_guard_managed_organization_enterprise();

DO $migration$
BEGIN
  IF current_schema() = 'public' THEN
    ALTER TABLE public."allauthProjectBackendCredential"
      DROP CONSTRAINT IF EXISTS "allauthProjectBackendCredential_scope_check",
      ADD CONSTRAINT "allauthProjectBackendCredential_scope_check"
        CHECK (scope IN ('directory:read', 'organizations:manage'));
  END IF;
END;
$migration$;
