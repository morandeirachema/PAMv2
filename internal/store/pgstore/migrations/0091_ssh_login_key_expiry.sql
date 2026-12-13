-- PAMv2's Phase 14, finding EE: a key for the SSH proxy registered while its
-- owner was signed in with a token that expires carries that expiry, and the
-- proxy refuses it after. NULL is no expiry: every key registered before, and
-- one registered with a token that has none, or by another way in.
ALTER TABLE ssh_login_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NULL;
