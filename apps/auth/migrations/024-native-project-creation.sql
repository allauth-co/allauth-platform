-- New releases opt in during the registry INSERT. Old releases and existing realms keep their writer.
DO $migration$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;
  ALTER TABLE public."allauthProject"
    ADD COLUMN "projectEngineNativeFromCreation" BOOLEAN NOT NULL DEFAULT FALSE;

  CREATE FUNCTION public.allauth_initialize_project_writer()
  RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $initialize$
  BEGIN
    IF NEW.environment='production' THEN
      PERFORM public.allauth_register_project_engine_production(NEW.id,NEW."workspaceId");
    ELSIF NEW."workspaceId"<>'00000000-0000-4000-8000-000000000001' THEN
      PERFORM public.allauth_register_project_engine_development(NEW.id,NEW."workspaceId");
    END IF;
    PERFORM public.allauth_switch_project_engine_writer(NEW.id,'legacy',0,'allauth');
    RETURN NULL;
  END;
  $initialize$;

  CREATE TRIGGER allauth_initialize_project_writer AFTER INSERT ON public."allauthProject"
    FOR EACH ROW WHEN (NEW."projectEngineNativeFromCreation")
    EXECUTE FUNCTION public.allauth_initialize_project_writer();

  CREATE FUNCTION public.allauth_preserve_initial_project_writer()
  RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $preserve$
  BEGIN
    IF NEW."projectEngineNativeFromCreation" IS DISTINCT FROM OLD."projectEngineNativeFromCreation"
       OR (OLD."projectEngineNativeFromCreation" AND (
         NEW.id IS DISTINCT FROM OLD.id OR NEW."workspaceId" IS DISTINCT FROM OLD."workspaceId"
         OR NEW."schemaName" IS DISTINCT FROM OLD."schemaName" OR NEW.environment IS DISTINCT FROM OLD.environment
       )) THEN
      RAISE EXCEPTION USING ERRCODE='AU001', MESSAGE='The initial project writer binding cannot change.';
    END IF;
    RETURN NEW;
  END;
  $preserve$;

  CREATE TRIGGER allauth_preserve_initial_project_writer
    BEFORE UPDATE OF "projectEngineNativeFromCreation", id, "workspaceId", "schemaName", environment
    ON public."allauthProject" FOR EACH ROW EXECUTE FUNCTION public.allauth_preserve_initial_project_writer();
END;
$migration$;
