-- Account-level budgets and shared UTC counters are platform-owned.
DO $$
BEGIN
 IF current_schema() <> 'public' THEN RETURN; END IF;
 CREATE TABLE public."allauthServicePolicy" (
   "realmId" text PRIMARY KEY,
   version integer NOT NULL CHECK (version > 0),
   policy jsonb NOT NULL,
   "updatedAt" timestamptz NOT NULL DEFAULT now()
 );
 CREATE TABLE public."allauthServiceUsage" (
   scope text NOT NULL,
   service text NOT NULL CHECK (service IN ('sms', 'challenge')),
   month date NOT NULL,
   used integer NOT NULL CHECK (used >= 0),
   PRIMARY KEY(month, service, scope)
 );
 -- A Verify service may reuse an active verification when a code is resent.
 CREATE TABLE public."allauthVerificationBinding" (
   id text PRIMARY KEY,
   context text NOT NULL,
   "expiresAt" timestamptz NOT NULL
 );
 CREATE INDEX "allauthVerificationBinding_expiry" ON public."allauthVerificationBinding" ("expiresAt");
END $$;
