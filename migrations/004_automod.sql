BEGIN;
CREATE TABLE IF NOT EXISTS public.automod_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.automod_incidents (
    id bigserial PRIMARY KEY,
    guild_id bigint NOT NULL,
    user_id bigint NOT NULL,
    channel_id bigint NOT NULL,
    message_id bigint NOT NULL,
    category text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('light','severe','critical')),
    reason text NOT NULL,
    source text NOT NULL,
    observed boolean NOT NULL,
    action text NOT NULL DEFAULT 'pending',
    deleted boolean NOT NULL DEFAULT false,
    previous_until timestamptz,
    applied_until timestamptz,
    reverted_by bigint,
    reverted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (guild_id, message_id)
);
CREATE INDEX IF NOT EXISTS automod_history_idx ON public.automod_incidents (guild_id,user_id,created_at DESC);
ALTER TABLE public.automod_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.automod_incidents ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.automod_settings, public.automod_incidents FROM anon, authenticated;
COMMIT;
