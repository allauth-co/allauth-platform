-- Organization ownership checks are separate from SSO sign-in and directory control.
DO $migration$
BEGIN
  IF current_schema() = 'public' THEN RETURN; END IF;
  CREATE TABLE "allauthEnrollmentProof" (
    id uuid PRIMARY KEY,
    "organizationId" text NOT NULL REFERENCES organization(id) ON DELETE CASCADE,
    domain text NOT NULL CHECK (length(domain) BETWEEN 3 AND 220 AND domain=lower(domain)),
    challenge text NOT NULL,
    "expiresAt" timestamptz NOT NULL,
    verified boolean NOT NULL DEFAULT false,
    UNIQUE ("organizationId",domain),
    UNIQUE (id,"organizationId",domain)
  );
  ALTER TABLE "allauthOrganizationDomain"
    ALTER COLUMN "providerRow" DROP NOT NULL,
    ADD COLUMN proof uuid,
    ADD FOREIGN KEY (proof,"organizationId",domain)
      REFERENCES "allauthEnrollmentProof" (id,"organizationId",domain) ON DELETE CASCADE,
    ADD CHECK (("providerRow" IS NULL) <> (proof IS NULL));
END
$migration$;
