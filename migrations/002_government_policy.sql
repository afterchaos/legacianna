-- Optional government delegation. Existing Security configuration is preserved.
-- Apply manually; this file is never executed at startup.
BEGIN;
ALTER TABLE public.security_settings
    ADD COLUMN IF NOT EXISTS government_policy jsonb NOT NULL
    DEFAULT '{"enabled":false,"rules":{}}'::jsonb;
ALTER TABLE public.security_settings ENABLE ROW LEVEL SECURITY;
COMMIT;
