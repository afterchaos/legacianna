-- Optional penalty for enabling Administrator on a role. Disabled by default.
BEGIN;
ALTER TABLE public.security_settings
    ADD COLUMN IF NOT EXISTS block_admin_activation boolean NOT NULL DEFAULT false;
COMMIT;
