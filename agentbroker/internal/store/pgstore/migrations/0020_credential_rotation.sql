-- Phase 36: when a credential's secret was last changed on the target and the
-- vault updated to match. NULL for a secret never rotated (its age counts from
-- created_at). The secret itself stays in secret_enc, sealed like every secret.
ALTER TABLE credentials
    ADD COLUMN rotated_at TIMESTAMPTZ;
