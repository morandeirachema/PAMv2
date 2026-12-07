-- Phase 34: an ssh_ca credential's public half, the line hosts install as
-- TrustedUserCAKeys. Derived from the sealed private key when the row is
-- created and public by nature; secret_enc stays the only sealed column.
ALTER TABLE credentials
    ADD COLUMN public_key TEXT NOT NULL DEFAULT '';
