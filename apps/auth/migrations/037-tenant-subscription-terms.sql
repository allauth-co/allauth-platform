-- Only provider reconciliation supplies timing and seat evidence.
DO $tenant$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;
  ALTER TABLE public."allauthTenantCustomer"
    ADD COLUMN "trialEnd" timestamptz,
    ADD COLUMN "purchasedSeats" integer CHECK ("purchasedSeats" BETWEEN 1 AND 1000000);
END
$tenant$;
