BEGIN;
CREATE TABLE IF NOT EXISTS public.media_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.media_cache (
    guild_id bigint NOT NULL,
    hash text NOT NULL,
    version text NOT NULL,
    classification jsonb NOT NULL,
    analyzed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY(guild_id, hash, version)
);
CREATE INDEX IF NOT EXISTS media_cache_expiry_idx ON public.media_cache(expires_at);
CREATE TABLE IF NOT EXISTS public.media_incidents (
    incident_id bigint PRIMARY KEY REFERENCES public.automod_incidents(id),
    kind text NOT NULL,
    hash text,
    classification jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS public.media_usage (
    guild_id bigint NOT NULL,
    day date NOT NULL,
    requests integer NOT NULL DEFAULT 0 CHECK(requests>=0),
    PRIMARY KEY(guild_id, day)
);
ALTER TABLE public.media_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.media_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.media_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.media_usage ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.media_settings, public.media_cache, public.media_incidents, public.media_usage FROM anon, authenticated;
COMMIT;
