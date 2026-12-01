-- Admit Agent hosts for the exact AllAuth writer revision that inherited an empty Agent realm.
DO $migration$
DECLARE
  project_id TEXT;
BEGIN
  IF current_schema() <> 'public' THEN
    -- Tenant migrations follow the committed public schema change. Drain requests
    -- before inspecting already-active projects, in the same lock order as cutover.
    SELECT p.id INTO project_id FROM public."allauthProject" p
      WHERE p."schemaName"=current_schema() AND public.allauth_project_engine_binding_allowed(p.id,p."schemaName");
    IF FOUND THEN
      PERFORM pg_advisory_xact_lock(public.allauth_project_engine_admission_key(project_id));
      PERFORM pg_advisory_xact_lock(public.allauth_project_engine_writer_key(project_id));
      UPDATE public."allauthProjectEngineWriter" SET revision=revision
        WHERE "projectId"=project_id AND writer='allauth' AND "nativeAgentRevision" IS NULL;
    END IF;
    RETURN;
  END IF;

  ALTER TABLE public."allauthProjectEngineWriter" ADD COLUMN "nativeAgentRevision" INTEGER
    CHECK ("nativeAgentRevision" IS NULL OR (writer='allauth' AND "nativeAgentRevision"=revision));

  CREATE FUNCTION public.allauth_admit_native_agent_writer()
  RETURNS TRIGGER LANGUAGE plpgsql SET search_path=pg_catalog AS $admit$
  DECLARE
    realm_schema TEXT;
    native_from_creation BOOLEAN;
    empty_realm BOOLEAN;
  BEGIN
    -- The operator takes both locks before modifying this row. The same locks
    -- cover initial provisioning, existing-project backfill and direct writes.
    PERFORM pg_advisory_xact_lock(public.allauth_project_engine_admission_key(NEW."projectId"));
    PERFORM pg_advisory_xact_lock(public.allauth_project_engine_writer_key(NEW."projectId"));
    NEW."nativeAgentRevision" := NULL;
    IF NEW.writer <> 'allauth' THEN RETURN NEW; END IF;
    IF TG_OP='UPDATE' AND OLD."projectId"=NEW."projectId" AND OLD.writer='allauth'
      AND OLD.revision=NEW.revision AND OLD."nativeAgentRevision"=NEW.revision THEN
      NEW."nativeAgentRevision" := NEW.revision;
      RETURN NEW;
    END IF;
    SELECT p."schemaName", p."projectEngineNativeFromCreation" INTO realm_schema,native_from_creation
      FROM public."allauthProject" p WHERE p.id=NEW."projectId"
      AND public.allauth_project_engine_binding_allowed(p.id,p."schemaName");
    IF NOT FOUND THEN RETURN NEW; END IF;
    IF native_from_creation AND NEW.revision=1 THEN
      empty_realm := TRUE;
    ELSE
      EXECUTE format($check$
        SELECT NOT (
          EXISTS (SELECT 1 FROM %1$I."agentHost") OR EXISTS (SELECT 1 FROM %1$I.agent)
          OR EXISTS (SELECT 1 FROM %1$I."agentCapabilityGrant") OR EXISTS (SELECT 1 FROM %1$I."approvalRequest")
          OR EXISTS (SELECT 1 FROM %1$I.verification WHERE "expiresAt">clock_timestamp()
            AND identifier LIKE ANY (ARRAY['agent-status-jti:%%','host-registration-jti:%%','host-agent-key-rotation-jti:%%']))
        )$check$, realm_schema) INTO empty_realm;
    END IF;
    IF empty_realm THEN NEW."nativeAgentRevision" := NEW.revision; END IF;
    RETURN NEW;
  END;
  $admit$;
  REVOKE EXECUTE ON FUNCTION public.allauth_admit_native_agent_writer() FROM PUBLIC;
  CREATE TRIGGER allauth_admit_native_agent_writer BEFORE INSERT OR UPDATE OF "projectId",writer,revision,"nativeAgentRevision"
    ON public."allauthProjectEngineWriter" FOR EACH ROW EXECUTE FUNCTION public.allauth_admit_native_agent_writer();
END;
$migration$;
