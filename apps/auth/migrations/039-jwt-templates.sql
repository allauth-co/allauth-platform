-- A project provisions its first template key only when its owner saves a template.
CREATE TABLE IF NOT EXISTS "allauthJwtTemplateSettings" (
  "projectId" text PRIMARY KEY,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  templates jsonb NOT NULL CHECK (jsonb_typeof(templates) = 'array' AND jsonb_array_length(templates) <= 8),
  "publicKey" jsonb NOT NULL,
  "privateKey" text NOT NULL,
  "previousKey" jsonb,
  "previousUntil" timestamptz,
  "updatedAt" timestamptz NOT NULL DEFAULT now(),
  CHECK (("previousKey" IS NULL) = ("previousUntil" IS NULL))
);
