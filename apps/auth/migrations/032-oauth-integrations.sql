-- The immutable realm ID keys the platform-owned connection policy.
DO $$
BEGIN
 IF current_schema() <> 'public' THEN RETURN; END IF;
 CREATE TABLE public.oauth_integration (
  "realmId" text PRIMARY KEY,
  version integer NOT NULL CHECK (version > 0),
  policy jsonb NOT NULL,
  "updatedAt" timestamptz NOT NULL DEFAULT now()
 );
END $$;
