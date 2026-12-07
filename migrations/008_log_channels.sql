-- Optional destinations by category. Existing channels remain fallbacks.
BEGIN;
ALTER TABLE public.security_settings
    ADD COLUMN IF NOT EXISTS log_channels jsonb NOT NULL DEFAULT '{}'::jsonb;
COMMIT;
