-- Based on docs/security_schema.json, inspected read-only on 2026-12-05.
-- Additive only. Apply manually with a migration account, before deployment.
BEGIN;
ALTER TABLE public.security_settings
    ADD COLUMN IF NOT EXISTS approval_channel_id bigint,
    ADD COLUMN IF NOT EXISTS contain_unknown boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS restore_removals boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS request_ttl integer NOT NULL DEFAULT 86400,
    ADD COLUMN IF NOT EXISTS mass_threshold integer NOT NULL DEFAULT 5;
ALTER TABLE public.role_requests
    ADD COLUMN IF NOT EXISTS operation text NOT NULL DEFAULT 'grant',
    ADD COLUMN IF NOT EXISTS channel_id bigint,
    ADD COLUMN IF NOT EXISTS message_id bigint,
    ADD COLUMN IF NOT EXISTS execution_state jsonb NOT NULL DEFAULT '{}'::jsonb;
-- Existing status CHECK is intentionally retained; approved = durable execution intent.
-- executed/failed are terminal. Uncertain intents are reconciled, never blindly retried.
CREATE INDEX IF NOT EXISTS role_requests_security_pending
    ON public.role_requests (guild_id, expires_at) WHERE status IN ('pending','approved');
CREATE INDEX IF NOT EXISTS security_logs_guild_time
    ON public.security_logs (guild_id, created_at DESC);
CREATE INDEX IF NOT EXISTS security_logs_audit_event
    ON public.security_logs (guild_id, role_id, (details->>'audit_id'), action)
    WHERE details ? 'audit_id';
ALTER TABLE public.trusted_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.protected_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_settings ENABLE ROW LEVEL SECURITY;
COMMIT;
