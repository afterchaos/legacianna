BEGIN;
CREATE TABLE IF NOT EXISTS public.moderation_settings (
    guild_id bigint PRIMARY KEY,
    settings jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.moderation_cases (
    id bigserial PRIMARY KEY,
    guild_id bigint NOT NULL,
    request_id text NOT NULL,
    actor_id bigint NOT NULL,
    target_id bigint NOT NULL,
    action text NOT NULL CHECK (action IN ('ban','unban','timeout','untimeout')),
    reason text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','applied','preserved','failed','uncertain')),
    deadline timestamptz,
    previous_deadline timestamptz,
    evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
    source jsonb NOT NULL DEFAULT '{}'::jsonb,
    log_channel_id bigint,
    log_message_id bigint,
    log_synced boolean NOT NULL DEFAULT false,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(guild_id,request_id)
);
CREATE INDEX IF NOT EXISTS moderation_history_idx ON public.moderation_cases(guild_id,target_id,id DESC);
CREATE INDEX IF NOT EXISTS moderation_logs_pending_idx ON public.moderation_cases(updated_at) WHERE NOT log_synced;
ALTER TABLE public.moderation_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.moderation_cases ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.moderation_settings,public.moderation_cases FROM anon,authenticated;
COMMIT;
