BEGIN;
CREATE TABLE IF NOT EXISTS public.security_bypass (
    guild_id bigint NOT NULL CHECK (guild_id > 0),
    user_id bigint NOT NULL CHECK (user_id > 0),
    added_by bigint NOT NULL CHECK (added_by > 0),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 300),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id,user_id)
);
ALTER TABLE public.security_bypass ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.security_bypass FROM anon,authenticated;
COMMIT;
