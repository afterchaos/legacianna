BEGIN;
CREATE TABLE IF NOT EXISTS public.xp_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.xp_members (
    guild_id bigint NOT NULL,
    user_id bigint NOT NULL,
    total_xp bigint NOT NULL DEFAULT 0 CHECK (total_xp >= 0),
    level bigint NOT NULL DEFAULT 0 CHECK (level >= 0),
    message_xp bigint NOT NULL DEFAULT 0 CHECK (message_xp >= 0),
    voice_xp bigint NOT NULL DEFAULT 0 CHECK (voice_xp >= 0),
    valid_messages bigint NOT NULL DEFAULT 0 CHECK (valid_messages >= 0),
    voice_seconds bigint NOT NULL DEFAULT 0 CHECK (voice_seconds >= 0),
    last_message_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id)
);
CREATE INDEX IF NOT EXISTS xp_ranking_idx ON public.xp_members (guild_id, total_xp DESC, user_id);
CREATE TABLE IF NOT EXISTS public.xp_events (
    guild_id bigint NOT NULL,
    event_type text NOT NULL CHECK (event_type IN ('message','voice','admin')),
    event_id text NOT NULL,
    user_id bigint,
    amount bigint NOT NULL DEFAULT 0,
    fingerprint text,
    rejected boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, event_type, event_id)
);
CREATE INDEX IF NOT EXISTS xp_duplicate_message_idx ON public.xp_events (guild_id, user_id, fingerprint, created_at DESC)
    WHERE event_type='message' AND NOT rejected;
CREATE TABLE IF NOT EXISTS public.xp_rewards (
    guild_id bigint NOT NULL,
    user_id bigint NOT NULL,
    role_id bigint NOT NULL,
    level bigint NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id, role_id)
);
ALTER TABLE public.xp_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.xp_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.xp_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.xp_rewards ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.xp_settings, public.xp_members, public.xp_events, public.xp_rewards FROM anon, authenticated;
COMMIT;
