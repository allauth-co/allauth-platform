-- A single unique mailbox key arbitrates every primary writer and verified secondary
-- claim, even with concurrent sign-up, provider provisioning or email changes.
DO $migration$
BEGIN
  IF current_schema() = 'public' THEN RETURN; END IF;
  LOCK TABLE "user" IN SHARE ROW EXCLUSIVE MODE;
  CREATE TABLE "allauthProfileEmail" (
    mailbox bytea PRIMARY KEY,
    "primaryCount" integer NOT NULL DEFAULT 0 CHECK ("primaryCount" >= 0),
    id uuid UNIQUE,
    "userId" text REFERENCES "user"(id) ON DELETE CASCADE,
    email text,
    "verifiedAt" timestamptz,
    CHECK (("primaryCount" > 0 AND id IS NULL AND "userId" IS NULL AND email IS NULL AND "verifiedAt" IS NULL)
        OR ("primaryCount" = 0 AND id IS NOT NULL AND "userId" IS NOT NULL AND email IS NOT NULL AND "verifiedAt" IS NOT NULL
            AND email=lower(btrim(email)) AND length(email) BETWEEN 3 AND 320 AND mailbox=sha256(convert_to(email,'UTF8'))))
  );
  CREATE INDEX "allauthProfileEmail_user" ON "allauthProfileEmail" ("userId") WHERE "userId" IS NOT NULL;
  -- Keep legacy case variants intact and reserve their normalized address until all are gone.
  INSERT INTO "allauthProfileEmail" (mailbox,"primaryCount")
    SELECT sha256(convert_to(lower(btrim(email)),'UTF8')),count(*) FROM "user" GROUP BY 1;

  CREATE TABLE "allauthProfileEmailChallenge" (
    "userId" text PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
    "sessionId" text NOT NULL REFERENCES "session"(id) ON DELETE CASCADE,
    id uuid NOT NULL UNIQUE,
    action text NOT NULL CHECK (action IN ('add','remove','promote')),
    "addressId" uuid,
    email text NOT NULL,
    "primaryEmail" text NOT NULL,
    proof text NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    "expiresAt" timestamptz NOT NULL,
    CHECK ((action='add')=("addressId" IS NULL))
  );
  CREATE INDEX "allauthProfileEmailChallenge_session" ON "allauthProfileEmailChallenge" ("sessionId");

  CREATE FUNCTION allauth_guard_profile_email() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
    DECLARE
      old_key bytea;
      new_key bytea;
      primary_count integer;
      changed integer;
    BEGIN
      IF TG_OP <> 'INSERT' THEN old_key:=sha256(convert_to(lower(btrim(OLD.email)),'UTF8')); END IF;
      IF TG_OP <> 'DELETE' THEN new_key:=sha256(convert_to(lower(btrim(NEW.email)),'UTF8')); END IF;
      IF TG_OP='UPDATE' THEN
        EXECUTE format('DELETE FROM %I."allauthProfileEmailChallenge" WHERE "userId"=$1', TG_TABLE_SCHEMA) USING OLD.id;
      END IF;
      IF old_key IS NOT DISTINCT FROM new_key THEN RETURN NULL; END IF;
      IF old_key IS NOT NULL THEN
        EXECUTE format('SELECT "primaryCount" FROM %I."allauthProfileEmail" WHERE mailbox=$1 FOR UPDATE', TG_TABLE_SCHEMA)
          INTO primary_count USING old_key;
        IF primary_count = 1 THEN
          EXECUTE format('DELETE FROM %I."allauthProfileEmail" WHERE mailbox=$1', TG_TABLE_SCHEMA) USING old_key;
        ELSIF primary_count > 1 THEN
          EXECUTE format('UPDATE %I."allauthProfileEmail" SET "primaryCount"="primaryCount"-1 WHERE mailbox=$1', TG_TABLE_SCHEMA) USING old_key;
        ELSE
          RAISE EXCEPTION 'Missing primary email reservation';
        END IF;
      END IF;
      IF new_key IS NOT NULL THEN
        EXECUTE format('INSERT INTO %I."allauthProfileEmail" AS r (mailbox,"primaryCount") VALUES ($1,1)
          ON CONFLICT (mailbox) DO UPDATE SET "primaryCount"=r."primaryCount"+1 WHERE r."primaryCount">0', TG_TABLE_SCHEMA)
          USING new_key;
        GET DIAGNOSTICS changed=ROW_COUNT;
        IF changed=0 THEN
          RAISE EXCEPTION USING ERRCODE='23505', CONSTRAINT='user_email_key', MESSAGE='Reserved profile email';
        END IF;
      END IF;
      RETURN NULL;
    END;
  $body$;
  CREATE TRIGGER allauth_guard_profile_email
    AFTER INSERT OR DELETE OR UPDATE OF email,"emailVerified",banned,"directoryManaged","directoryDisabled","isAnonymous" ON "user"
    FOR EACH ROW EXECUTE FUNCTION allauth_guard_profile_email();
END;
$migration$;
