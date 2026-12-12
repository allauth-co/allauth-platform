-- Preserve the ordinary credential deadline separately from the shorter
-- deadline consumed by every session reader, including legacy signed calls.
-- Null on pre-existing sessions and on projects that have not opted in.
ALTER TABLE "session"
  ADD COLUMN "allauthRenewalExpiresAt" TIMESTAMPTZ,
  ADD COLUMN "allauthAbsoluteExpiresAt" TIMESTAMPTZ;
