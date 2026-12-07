-- Adds observation mode to administrative protection; keeps existing behavior.
BEGIN;
ALTER TABLE public.security_settings ADD COLUMN IF NOT EXISTS observe boolean NOT NULL DEFAULT false;
COMMIT;
