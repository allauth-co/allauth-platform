-- A request's internal correlation key is independent of cookies, session
-- tokens and event metadata. Adding the nullable columns before their defaults
-- leaves historical data untouched and avoids rewriting retained event tables.
ALTER TABLE "allauthEvent" ADD COLUMN "authAttemptId" uuid;
ALTER TABLE "allauthEvent" ALTER COLUMN "authAttemptId"
  SET DEFAULT NULLIF(current_setting('allauth.auth_attempt_id', true), '')::uuid;
ALTER TABLE "allauthSessionTask" ADD COLUMN "authAttemptId" uuid;
ALTER TABLE "allauthSessionTask" ALTER COLUMN "authAttemptId"
  SET DEFAULT NULLIF(current_setting('allauth.auth_attempt_id', true), '')::uuid;
