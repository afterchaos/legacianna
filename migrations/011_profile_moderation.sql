BEGIN;
CREATE TABLE IF NOT EXISTS public.profile_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.profile_incidents (
    id bigserial PRIMARY KEY,
    guild_id bigint NOT NULL,
    user_id bigint NOT NULL,
    field text NOT NULL,
    fingerprint text NOT NULL,
    classification jsonb NOT NULL,
    observed boolean NOT NULL,
    action text NOT NULL DEFAULT 'pending',
    notified boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS profile_history_idx ON public.profile_incidents(guild_id,user_id,created_at DESC);
ALTER TABLE public.profile_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profile_incidents ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.profile_settings, public.profile_incidents FROM anon, authenticated;
COMMIT;
