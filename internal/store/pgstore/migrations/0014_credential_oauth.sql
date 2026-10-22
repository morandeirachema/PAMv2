-- Phase 27: an OAuth 2.0 client-credentials registration toward an upstream MCP
-- server. The client secret stays in secret_enc, sealed like every secret; these
-- three are public parameters of the registration and never secret.
ALTER TABLE credentials
    ADD COLUMN token_url TEXT NOT NULL DEFAULT '',
    ADD COLUMN client_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN scope     TEXT NOT NULL DEFAULT '';
