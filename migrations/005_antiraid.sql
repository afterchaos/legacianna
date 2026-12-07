BEGIN;
CREATE TABLE IF NOT EXISTS public.antiraid_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.antiraid_incidents (
    id bigserial PRIMARY KEY, guild_id bigint NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(), ended_at timestamptz,
    peak_level integer NOT NULL DEFAULT 0,
    observed boolean NOT NULL,
    report jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS antiraid_history ON public.antiraid_incidents(guild_id, started_at DESC);
CREATE TABLE IF NOT EXISTS public.antiraid_state (
    guild_id bigint PRIMARY KEY, level integer NOT NULL DEFAULT 0 CHECK(level BETWEEN 0 AND 3),
    incident_id bigint REFERENCES public.antiraid_incidents(id),
    manual boolean NOT NULL DEFAULT false,
    last_activity timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.antiraid_quarantine (
    guild_id bigint NOT NULL, user_id bigint NOT NULL, role_id bigint NOT NULL,
    incident_id bigint REFERENCES public.antiraid_incidents(id),
    created_at timestamptz NOT NULL DEFAULT now(), released_at timestamptz,
    manual_review boolean NOT NULL, status text NOT NULL DEFAULT 'pending',
    reason text NOT NULL, PRIMARY KEY(guild_id,user_id)
);
CREATE TABLE IF NOT EXISTS public.antiraid_snapshots (
    id bigserial PRIMARY KEY, guild_id bigint NOT NULL,
    scope text NOT NULL, resource text NOT NULL, channel_id bigint NOT NULL DEFAULT 0,
    target_id bigint NOT NULL DEFAULT 0,
    original jsonb NOT NULL, applied jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending', error text,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(guild_id,scope,resource,channel_id,target_id)
);
CREATE INDEX IF NOT EXISTS antiraid_pending_snapshots ON public.antiraid_snapshots(guild_id,scope)
    WHERE status IN ('pending','applied','failed');
ALTER TABLE public.antiraid_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antiraid_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antiraid_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antiraid_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antiraid_snapshots ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.antiraid_settings,public.antiraid_incidents,public.antiraid_state,
    public.antiraid_quarantine,public.antiraid_snapshots FROM anon,authenticated;
COMMIT;
