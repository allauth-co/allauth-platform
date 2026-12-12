-- Pre-account SMS proof and second-factor proof are purpose-bound, distinct from
-- the existing primary sign-in and signed-in phone enrollment records.
CREATE TABLE "allauthPhoneProof" (
  id text PRIMARY KEY,
  purpose text NOT NULL CHECK (purpose IN ('sign-up','second-factor')),
  "userId" text REFERENCES "user"(id) ON DELETE CASCADE,
  binding text NOT NULL, digest text NOT NULL, suffix text NOT NULL, sid text NOT NULL,
  origin text NOT NULL, version integer NOT NULL, attempts integer NOT NULL DEFAULT 0,
  "expiresAt" timestamptz NOT NULL, "confirmedAt" timestamptz,
  CHECK (("userId" IS NULL) = (purpose='sign-up')),
  UNIQUE (purpose,binding)
);
CREATE INDEX "allauthPhoneProof_expiry" ON "allauthPhoneProof" ("expiresAt");
ALTER TABLE "allauthSessionTask" ADD COLUMN "smsDigest" text,
  ADD COLUMN "smsVerified" boolean NOT NULL DEFAULT false;
