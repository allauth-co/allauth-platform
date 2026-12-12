-- Platform-only. Old hosted account and API names must never route to a different
-- tenant, including after an owner removes the last application and its workspace.
DO $migration$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;

CREATE TABLE public."allauthRetiredProjectSlug" (
  slug TEXT PRIMARY KEY CHECK (slug ~ '^[a-z][a-z0-9-]{1,47}$'),
  "retiredAt" TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE FUNCTION public.allauth_reject_retired_project_slug()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
  IF EXISTS (SELECT 1 FROM public."allauthRetiredProjectSlug" WHERE slug=NEW.slug) THEN
    RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='This project identifier is retired.';
  END IF;
  RETURN NULL;
END;
$guard$;

-- AFTER waits for an in-flight removal via the live registry's UNIQUE index.
CREATE TRIGGER allauth_reject_retired_project_slug
  AFTER INSERT OR UPDATE OF slug ON public."allauthProject"
  FOR EACH ROW EXECUTE FUNCTION public.allauth_reject_retired_project_slug();
END;
$migration$;
