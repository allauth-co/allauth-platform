-- Realm-local. A grant is bound to one address and can only be consumed once.
CREATE TABLE "allauthRegistration" (
  id text PRIMARY KEY,
  email text NOT NULL UNIQUE CHECK (email = lower(email)),
  status text NOT NULL CHECK (status IN ('waiting','invited','approved','declined','revoked','used')),
  version integer NOT NULL DEFAULT 1,
  "createdAt" timestamptz NOT NULL DEFAULT now(),
  "updatedAt" timestamptz NOT NULL DEFAULT now(),
  "expiresAt" timestamptz NOT NULL,
  "actorId" text
);
CREATE INDEX "allauthRegistration_queue" ON "allauthRegistration" (status,"updatedAt" DESC,id DESC);
CREATE INDEX "allauthRegistration_expiry" ON "allauthRegistration" ("expiresAt");

CREATE TABLE "allauthRegistrationAcceptance" (
  "userId" text PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
  "termsUrl" text NOT NULL,
  "termsVersion" text NOT NULL,
  "acceptedAt" timestamptz NOT NULL,
  "receiptId" text NOT NULL UNIQUE
);
