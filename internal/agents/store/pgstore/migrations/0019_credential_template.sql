-- Phase 35: an ephemeral_role credential names the template role a login
-- minted per call joins. The administrative password stays in secret_enc,
-- sealed like every secret; the template's name is not secret.
ALTER TABLE credentials
    ADD COLUMN template TEXT NOT NULL DEFAULT '';
