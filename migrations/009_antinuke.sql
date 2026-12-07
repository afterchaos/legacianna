BEGIN;
ALTER TABLE public.trusted_users ADD COLUMN IF NOT EXISTS admin_actions text[] NOT NULL DEFAULT '{}';
ALTER TABLE public.trusted_users ADD COLUMN IF NOT EXISTS maintenance_actions text[] NOT NULL DEFAULT '{}';
ALTER TABLE public.trusted_users ADD COLUMN IF NOT EXISTS maintenance_until timestamptz;
CREATE TABLE IF NOT EXISTS public.antinuke_settings (
    guild_id bigint PRIMARY KEY, settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_activity timestamptz, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.antinuke_incidents (
    id bigserial PRIMARY KEY, guild_id bigint NOT NULL, actor_id bigint NOT NULL,
    status text NOT NULL DEFAULT 'open', observed boolean NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb, result jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS antinuke_incident_history ON public.antinuke_incidents(guild_id,created_at DESC);
CREATE TABLE IF NOT EXISTS public.antinuke_events (
    guild_id bigint NOT NULL, audit_id bigint NOT NULL, actor_id bigint, action text NOT NULL,
    target_id bigint, occurred_at timestamptz NOT NULL, authorized boolean NOT NULL,
    incident_id bigint REFERENCES public.antinuke_incidents(id),
    details jsonb NOT NULL DEFAULT '{}'::jsonb, PRIMARY KEY(guild_id,audit_id)
);
CREATE INDEX IF NOT EXISTS antinuke_actor_events ON public.antinuke_events(guild_id,actor_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS antinuke_event_retention ON public.antinuke_events(occurred_at) WHERE incident_id IS NULL;
CREATE TABLE IF NOT EXISTS public.antinuke_backups (
    id bigserial PRIMARY KEY, guild_id bigint NOT NULL, created_by bigint,
    payload jsonb NOT NULL, digest text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS antinuke_backup_history ON public.antinuke_backups(guild_id,created_at DESC);
CREATE TABLE IF NOT EXISTS public.protection_lockdown_claims (
    guild_id bigint NOT NULL, source text NOT NULL, incident_id text,
    requested_by bigint, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(guild_id,source)
);
-- Reuse the existing durable recovery jobs, leases and step journal.
ALTER TABLE public.antiraid_rebuilds ALTER COLUMN incident_id DROP NOT NULL;
ALTER TABLE public.antiraid_rebuilds ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'template';
ALTER TABLE public.antiraid_rebuilds ADD COLUMN IF NOT EXISTS snapshot_id bigint REFERENCES public.antinuke_backups(id);
ALTER TABLE public.antinuke_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antinuke_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antinuke_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antinuke_backups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.protection_lockdown_claims ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.antinuke_settings,public.antinuke_incidents,public.antinuke_events,
    public.antinuke_backups,public.protection_lockdown_claims FROM anon,authenticated;
COMMIT;
