-- Empty signing fields keep all existing projects on opaque tokens.
DO $machine$
BEGIN
  IF current_schema() = 'public' THEN RETURN; END IF;
  ALTER TABLE "allauthMachinePolicy"
    ADD COLUMN "signingPublic" jsonb,
    ADD COLUMN "signingPrivate" text,
    ADD CONSTRAINT "allauthMachinePolicy_signing_pair"
      CHECK (("signingPublic" IS NULL) = ("signingPrivate" IS NULL));
  ALTER TABLE "allauthMachineToken" ADD COLUMN "signingKid" uuid;
END
$machine$;
