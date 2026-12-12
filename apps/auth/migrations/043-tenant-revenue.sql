-- Stripe cash receipts are scoped to a project's current opt-in period.
-- Existing subscription access and encrypted provider settings remain independent.
DO $revenue$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;

  ALTER TABLE public."allauthTenantIntegration" ADD COLUMN "revenueEnabledAt" timestamptz;

  CREATE TABLE public."allauthTenantRevenue" (
    "projectId" text NOT NULL REFERENCES public."allauthTenantIntegration"("projectId") ON DELETE CASCADE,
    "enabledAt" timestamptz NOT NULL,
    live boolean NOT NULL,
    "paymentHash" text NOT NULL CHECK (length("paymentHash")=64),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    amount bigint NOT NULL CHECK (amount>0),
    "paidAt" timestamptz NOT NULL,
    refunds jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(refunds)='array'),
    pending integer NOT NULL DEFAULT 0 CHECK (pending>=0),
    "refreshId" uuid,
    "checkedAt" timestamptz,
    PRIMARY KEY ("projectId","enabledAt",live,"paymentHash")
  );
END
$revenue$;
