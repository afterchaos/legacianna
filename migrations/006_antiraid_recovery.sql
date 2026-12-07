BEGIN;
CREATE TABLE IF NOT EXISTS public.antiraid_rebuilds (
    id bigserial PRIMARY KEY,
    guild_id bigint NOT NULL,
    incident_id bigint NOT NULL REFERENCES public.antiraid_incidents(id),
    status text NOT NULL DEFAULT 'waiting',
    template jsonb NOT NULL,
    backup jsonb,
    progress jsonb NOT NULL DEFAULT '{}'::jsonb,
    attackers bigint[] NOT NULL DEFAULT '{}',
    structural boolean NOT NULL DEFAULT false,
    error text,
    lease_owner text,
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(guild_id,incident_id)
);
ALTER TABLE public.antiraid_rebuilds ADD COLUMN IF NOT EXISTS structural boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS public.antiraid_rebuild_steps (
    rebuild_id bigint NOT NULL REFERENCES public.antiraid_rebuilds(id),
    step_key text NOT NULL,
    operation text NOT NULL,
    intent jsonb NOT NULL,
    result jsonb,
    status text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(rebuild_id,step_key)
);
CREATE INDEX IF NOT EXISTS antiraid_rebuild_pending ON public.antiraid_rebuilds(guild_id,status)
    WHERE status IN ('waiting','running','paused');
ALTER TABLE public.antiraid_rebuilds ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.antiraid_rebuild_steps ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.antiraid_rebuilds,public.antiraid_rebuild_steps FROM anon,authenticated;
COMMIT;
