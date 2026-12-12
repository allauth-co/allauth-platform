-- Management sends only. Existing invitations and requests do not enqueue mail.
ALTER TABLE "allauthRegistration"
  ADD COLUMN "mailRegistrationId" text,
  ADD COLUMN "mailVersion" integer,
  ADD COLUMN "mailAttemptedAt" timestamptz,
  ADD COLUMN "mailStatus" text CHECK ("mailStatus" IN ('reserved','sending','accepted','delivered','failed','cancelled'));
