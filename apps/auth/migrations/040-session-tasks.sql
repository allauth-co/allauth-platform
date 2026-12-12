-- Credentials and pending sign-in proofs have separate lifetimes. A task
-- authorizes only its own completion and is never a session or bearer token.
ALTER TABLE "user" ADD COLUMN "allauthPasswordResetRequired" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "allauthSessionTask" (
  digest TEXT PRIMARY KEY,
  "userId" TEXT NOT NULL UNIQUE REFERENCES "user"(id) ON DELETE CASCADE,
  origin TEXT NOT NULL,
  path TEXT NOT NULL,
  "rememberMe" BOOLEAN NOT NULL,
  "selectOrganization" BOOLEAN NOT NULL,
  "organizationId" TEXT,
  "enrollMfa" BOOLEAN NOT NULL,
  "factorDigest" TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  "expiresAt" TIMESTAMPTZ NOT NULL
);
CREATE INDEX "allauthSessionTask_expiry" ON "allauthSessionTask" ("expiresAt");

CREATE FUNCTION allauth_invalidate_session_task() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $invalidate$
BEGIN
  EXECUTE format('DELETE FROM %I."allauthSessionTask" WHERE "userId"=$1', TG_TABLE_SCHEMA) USING OLD.id;
  RETURN NEW;
END;
$invalidate$;
CREATE TRIGGER allauth_invalidate_session_task AFTER UPDATE OF email, "emailVerified", banned, "directoryDisabled", "directoryManaged", "twoFactorEnabled", role, "allauthPasswordResetRequired" ON "user"
FOR EACH ROW WHEN ((OLD.email, OLD."emailVerified", OLD.banned, OLD."directoryDisabled", OLD."directoryManaged", OLD."twoFactorEnabled", OLD.role, OLD."allauthPasswordResetRequired") IS DISTINCT FROM
(NEW.email, NEW."emailVerified", NEW.banned, NEW."directoryDisabled", NEW."directoryManaged", NEW."twoFactorEnabled", NEW.role, NEW."allauthPasswordResetRequired"))
EXECUTE FUNCTION allauth_invalidate_session_task();

-- Invalidate older sign-in proofs on every credential change. Only a verified
-- reset may clear the requirement, since even a rehash changes the stored value.
CREATE FUNCTION allauth_password_replaced() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $replaced$
BEGIN
  EXECUTE format('DELETE FROM %I."allauthSessionTask" WHERE "userId"=$1', TG_TABLE_SCHEMA) USING OLD."userId";
  RETURN NEW;
END;
$replaced$;
CREATE TRIGGER allauth_password_replaced AFTER UPDATE OF password ON "account"
FOR EACH ROW WHEN (NEW."providerId"='credential' AND OLD.password IS DISTINCT FROM NEW.password)
EXECUTE FUNCTION allauth_password_replaced();
