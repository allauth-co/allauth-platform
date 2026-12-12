-- Delegation never changes the member's workspace role or grants access to a project session.
DO $grants$
BEGIN
  IF current_schema() <> 'public' THEN RETURN; END IF;
  CREATE TABLE public."allauthWorkspaceReportGrant" (
    "memberId" text NOT NULL REFERENCES public."allauthWorkspaceMember"(id) ON DELETE CASCADE,
    "projectId" text NOT NULL REFERENCES public."allauthProject"(id) ON DELETE CASCADE,
    analytics boolean NOT NULL,
    audit boolean NOT NULL,
    revision uuid NOT NULL,
    CHECK (analytics OR audit),
    PRIMARY KEY ("memberId","projectId")
  );
  CREATE INDEX "allauthWorkspaceReportGrant_project" ON public."allauthWorkspaceReportGrant" ("projectId");
  CREATE FUNCTION public.allauth_clear_workspace_report_grants() RETURNS trigger LANGUAGE plpgsql AS $fn$
  BEGIN
    IF TG_TABLE_NAME='allauthProject' THEN
      DELETE FROM public."allauthWorkspaceReportGrant" WHERE "projectId"=OLD.id;
    ELSE
      DELETE FROM public."allauthWorkspaceReportGrant" WHERE "memberId"=OLD.id;
    END IF;
    RETURN NEW;
  END;
  $fn$;
  CREATE TRIGGER clear_workspace_member_reports AFTER UPDATE OF role,"workspaceId","userId"
    ON public."allauthWorkspaceMember" FOR EACH ROW
    WHEN (OLD.role<>NEW.role OR OLD."workspaceId"<>NEW."workspaceId" OR OLD."userId"<>NEW."userId")
    EXECUTE FUNCTION public.allauth_clear_workspace_report_grants();
  CREATE TRIGGER clear_workspace_project_reports AFTER UPDATE OF "workspaceId"
    ON public."allauthProject" FOR EACH ROW WHEN (OLD."workspaceId"<>NEW."workspaceId")
    EXECUTE FUNCTION public.allauth_clear_workspace_report_grants();
END
$grants$;

-- Never expose user-controlled action suffixes to report viewers or log destinations.
CREATE FUNCTION allauth_operator_event_type(value text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $type$
  SELECT CASE
    WHEN value IN ('auth.sign-in','security.sign-in-failed','user.created','user.updated','user.deleted',
      'session.created','session.deleted','session.revoked','session.signed-out','configuration.updated',
      'legacy.audit','workspace.reports.updated') THEN value
    WHEN split_part(value,'.',1) IN ('auth','session','user','organization','admin','security','account',
      'configuration','api-key','oauth2','mfa','directory','passkey','sso','workspace','machine') THEN split_part(value,'.',1)||'.event'
    ELSE 'other.event'
  END
$type$;

-- Preserve the 004 identity envelope. Redacted subscriptions receive a separate projection
-- before queuing, so replay and an older worker cannot expose profile data.
CREATE OR REPLACE FUNCTION "enqueueAllauthWebhookEvent"() RETURNS trigger LANGUAGE plpgsql AS $function$
DECLARE
  event_json jsonb;
  user_json jsonb;
  payload_json jsonb;
  log_json jsonb;
  log_id text;
  log_type text;
BEGIN
  event_json := jsonb_strip_nulls(jsonb_build_object(
    'id', NEW."id", 'type', NEW."type", 'outcome', NEW."outcome", 'actorId', NEW."actorId", 'userId', NEW."userId",
    'organizationId', NEW."organizationId", 'clientId', NEW."clientId", 'targetId', NEW."targetId",
    'ipAddress', NEW."ipAddress", 'userAgent', NEW."userAgent", 'createdAt', NEW."createdAt", 'metadata', NEW."metadata"
  ));
  IF NEW."userId" IS NOT NULL AND NEW."type" LIKE 'user.%' THEN
    EXECUTE format('SELECT jsonb_strip_nulls(jsonb_build_object(''id'',id,''name'',name,''email'',email,''emailVerified'',"emailVerified",''image'',image,''publicMetadata'',CASE WHEN octet_length("publicMetadata"::text)<=16384 THEN "publicMetadata" ELSE NULL END)) FROM %I."user" WHERE id=$1', TG_TABLE_SCHEMA)
    INTO user_json USING NEW."userId";
  END IF;
  payload_json := jsonb_build_object('id',NEW."id",'type',NEW."type",'timestamp',NEW."createdAt",'data',jsonb_strip_nulls(jsonb_build_object('event',event_json,'user',user_json)));
  EXECUTE format('SELECT %I.allauth_operator_event_type($1)',TG_TABLE_SCHEMA) INTO log_type USING NEW.type;
  log_id := encode(sha256(convert_to(TG_TABLE_SCHEMA || ':' || NEW.id,'UTF8')),'hex');
  log_json := jsonb_build_object('id',log_id,'type',log_type,'timestamp',NEW."createdAt",
    'data',jsonb_build_object('event',jsonb_build_object('id',log_id,'type',log_type,'createdAt',NEW."createdAt",'outcome',NEW.outcome)));
  EXECUTE format($queue$
    INSERT INTO %I."allauthWebhookDelivery" ("id","endpointId","eventId","eventType","payload","status","attempts","nextAttemptAt","createdAt")
    SELECT md5(id||CASE WHEN redacted THEN $4 ELSE $1 END)::uuid::text,id,
      CASE WHEN redacted THEN $4 ELSE $1 END, CASE WHEN redacted THEN $5 ELSE $2 END,
      CASE WHEN redacted THEN $6 ELSE $3 END,'pending',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP
    FROM (SELECT id,"eventTypes","eventTypes" ? 'audit.redacted' AS redacted FROM %I."allauthWebhookEndpoint" WHERE enabled) w
    WHERE redacted OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(w."eventTypes") s(value)
      WHERE s.value='*' OR s.value=$2 OR (right(s.value,2)='.*' AND left($2,length(s.value)-1)=left(s.value,length(s.value)-1)))
    ON CONFLICT ("endpointId","eventId") DO NOTHING
  $queue$, TG_TABLE_SCHEMA,TG_TABLE_SCHEMA)
  USING NEW.id,NEW.type,payload_json,log_id,log_type,log_json;
  RETURN NEW;
END;
$function$;
