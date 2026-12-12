-- Developer-managed integrations are separate from the hosted workspace subscription.
DO $tenant$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;

  CREATE TABLE public."allauthTenantIntegration" (
    "projectId" text PRIMARY KEY REFERENCES public."allauthProject"(id) ON DELETE CASCADE,
    version integer NOT NULL CHECK (version > 0),
    settings jsonb NOT NULL,
    credentials text NOT NULL,
    "usageKeyHash" text,
    "updatedBy" text NOT NULL,
    "updatedAt" timestamptz NOT NULL DEFAULT now()
  );

  CREATE TABLE public."allauthTenantCustomer" (
    "projectId" text NOT NULL REFERENCES public."allauthTenantIntegration"("projectId") ON DELETE CASCADE,
    provider text NOT NULL,
    reference text NOT NULL,
    "customerId" text,
    "subscriptionId" text,
    "checkoutId" text,
    "checkoutUntil" timestamptz,
    "leaseId" uuid,
    "leaseUntil" timestamptz,
    status text NOT NULL DEFAULT 'pending',
    product text,
    "periodEnd" timestamptz,
    "checkedAt" timestamptz,
    "reconcileAt" timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY ("projectId", provider, reference),
    UNIQUE ("projectId", provider, "customerId")
  );
  CREATE INDEX "allauthTenantCustomerDue" ON public."allauthTenantCustomer" ("reconcileAt");

  CREATE TABLE public."allauthTenantEvent" (
    "projectId" text NOT NULL REFERENCES public."allauthTenantIntegration"("projectId") ON DELETE CASCADE,
    provider text NOT NULL,
    id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('webhook','lead','usage','seats')),
    reference text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}',
    attempts integer NOT NULL DEFAULT 0,
    "availableAt" timestamptz NOT NULL DEFAULT now(),
    "completedAt" timestamptz,
    "leaseId" uuid,
    "createdAt" timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY ("projectId", provider, id)
  );
  CREATE INDEX "allauthTenantEventsDue" ON public."allauthTenantEvent" ("availableAt")
    WHERE "completedAt" IS NULL AND attempts < 8;
END
$tenant$;
