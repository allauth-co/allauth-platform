-- Realm-local, no cleartext phone numbers, challenge codes or message bodies.
CREATE TABLE "allauthPhone" (
  "userId" text PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
  digest text NOT NULL UNIQUE, suffix text NOT NULL,
  "verifiedAt" timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE "allauthPhoneChallenge" (
  id text PRIMARY KEY,
  "userId" text NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  "sessionId" text,
  digest text NOT NULL, suffix text NOT NULL, sid text NOT NULL,
  origin text NOT NULL, version integer NOT NULL, attempts integer NOT NULL DEFAULT 0,
  "expiresAt" timestamptz NOT NULL,
  UNIQUE ("userId", digest)
);
CREATE INDEX "allauthPhoneChallenge_expiry" ON "allauthPhoneChallenge" ("expiresAt");
CREATE TABLE "allauthDelivery" (
  id text PRIMARY KEY, channel text NOT NULL CHECK (channel IN ('email','sms')),
  recipient text NOT NULL, provider text NOT NULL,
  status text NOT NULL CHECK (status IN ('accepted','delivered','failed')),
  "createdAt" timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX "allauthDelivery_page" ON "allauthDelivery" (channel,"createdAt" DESC,id DESC);
