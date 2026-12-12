-- A missing policy means disabled. No project defaults, sample credentials or session rows.
DO $machine$
BEGIN
  IF current_schema() = 'public' THEN RETURN; END IF;

  CREATE TABLE "allauthMachinePolicy" (
    enabled boolean PRIMARY KEY CHECK (enabled),
    "enabledAt" timestamptz NOT NULL DEFAULT clock_timestamp()
  );
  CREATE TABLE "allauthMachine" (
    id uuid PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true REFERENCES "allauthMachinePolicy"(enabled) ON DELETE CASCADE,
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 80),
    "keyHash" text NOT NULL UNIQUE CHECK (length("keyHash") = 64),
    "organizationScopes" text[] NOT NULL CHECK (cardinality("organizationScopes") <= 16),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    "expiresAt" timestamptz NOT NULL,
    "createdAt" timestamptz NOT NULL DEFAULT clock_timestamp()
  );
  CREATE TABLE "allauthMachineGrant" (
    "machineId" uuid NOT NULL REFERENCES "allauthMachine"(id) ON DELETE CASCADE,
    audience uuid NOT NULL REFERENCES "allauthMachine"(id) ON DELETE CASCADE,
    scopes text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 16),
    PRIMARY KEY ("machineId", audience),
    CHECK ("machineId" <> audience)
  );
  CREATE TABLE "allauthMachineToken" (
    id uuid PRIMARY KEY,
    "tokenHash" text NOT NULL UNIQUE CHECK (length("tokenHash") = 64),
    "machineId" uuid NOT NULL,
    audience uuid NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 16),
    "expiresAt" timestamptz NOT NULL,
    FOREIGN KEY ("machineId", audience) REFERENCES "allauthMachineGrant"("machineId", audience) ON DELETE CASCADE
  );
  CREATE INDEX "allauthMachineToken_source" ON "allauthMachineToken" ("machineId", "expiresAt");
  CREATE INDEX "allauthMachineToken_audience" ON "allauthMachineToken" (audience);
  CREATE TABLE "allauthOrganizationAccessKey" (
    id uuid PRIMARY KEY,
    "organizationId" text NOT NULL REFERENCES "organization"(id) ON DELETE CASCADE,
    audience uuid NOT NULL REFERENCES "allauthMachine"(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    "keyHash" text NOT NULL UNIQUE CHECK (length("keyHash") = 64),
    scopes text[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 16),
    "expiresAt" timestamptz NOT NULL,
    "createdAt" timestamptz NOT NULL DEFAULT clock_timestamp()
  );
  CREATE INDEX "allauthOrganizationAccessKey_owner" ON "allauthOrganizationAccessKey" ("organizationId", "expiresAt");
  CREATE INDEX "allauthOrganizationAccessKey_audience" ON "allauthOrganizationAccessKey" (audience);
END $machine$;
