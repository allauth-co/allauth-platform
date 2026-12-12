-- Task approvals never become ambient Agent Auth grants. A session deletion ends access.
ALTER TABLE "agent" ADD COLUMN "allauthTaskOnly" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "allauthAgentTask" (
  id TEXT PRIMARY KEY,
  "agentId" TEXT NOT NULL REFERENCES "agent"(id) ON DELETE CASCADE,
  "hostId" TEXT NOT NULL REFERENCES "agentHost"(id) ON DELETE CASCADE,
  "userId" TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  "sessionId" TEXT REFERENCES "session"(id) ON DELETE SET NULL,
  "agentName" TEXT NOT NULL,
  "hostName" TEXT NOT NULL,
  reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 240),
  capabilities TEXT[] NOT NULL CHECK (cardinality(capabilities) BETWEEN 1 AND 3
    AND capabilities <@ ARRAY['allauth.profile.read','allauth.organizations.read','allauth.sessions.summary']),
  executed TEXT[] NOT NULL DEFAULT '{}' CHECK (executed <@ capabilities),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired','revoked','completed')),
  "createdAt" TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  "expiresAt" TIMESTAMPTZ NOT NULL
);
CREATE INDEX "allauthAgentTask_owner" ON "allauthAgentTask" ("userId","createdAt" DESC);
CREATE INDEX "allauthAgentTask_session" ON "allauthAgentTask" ("sessionId");
CREATE INDEX "allauthAgentTask_host" ON "allauthAgentTask" ("hostId");
CREATE UNIQUE INDEX "allauthAgentTask_open" ON "allauthAgentTask" ("agentId") WHERE status IN ('pending','approved');

-- A later reactivation or rotation back to the original key must not revive consent.
CREATE FUNCTION allauth_retire_agent_tasks() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $retire$
BEGIN
  EXECUTE format('UPDATE %I."allauthAgentTask" SET status=''revoked'', "updatedAt"=statement_timestamp()
      WHERE %I=$1 AND status IN (''pending'',''approved'')', TG_TABLE_SCHEMA, TG_ARGV[0]) USING OLD.id;
  RETURN NEW;
END;
$retire$;
CREATE TRIGGER allauth_retire_agent_tasks
  AFTER UPDATE OF "publicKey", "userId", status, "activatedAt" ON "agent"
  FOR EACH ROW WHEN ((OLD."publicKey",OLD."userId",OLD.status,OLD."activatedAt")
    IS DISTINCT FROM (NEW."publicKey",NEW."userId",NEW.status,NEW."activatedAt"))
  EXECUTE FUNCTION allauth_retire_agent_tasks('agentId');
CREATE TRIGGER allauth_retire_host_tasks
  AFTER UPDATE OF "publicKey", "userId", status, "activatedAt" ON "agentHost"
  FOR EACH ROW WHEN ((OLD."publicKey",OLD."userId",OLD.status,OLD."activatedAt")
    IS DISTINCT FROM (NEW."publicKey",NEW."userId",NEW.status,NEW."activatedAt"))
  EXECUTE FUNCTION allauth_retire_agent_tasks('hostId');
