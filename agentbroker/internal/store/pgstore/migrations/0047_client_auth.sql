-- Phase 63: an oauth_client credential may authenticate at its token endpoint
-- with a key instead of a secret (private_key_jwt): PAMvMCP signs a
-- one-minute assertion with the client key it holds in custody (Phase 56),
-- and the vault keeps no client secret for the row. client_auth says how the
-- client authenticates: '' is a secret in the Authorization header, as every
-- row from before; 'private_key_jwt' is an assertion, addressed to the
-- authorization server the row names in auth_issuer.
ALTER TABLE credentials ADD COLUMN client_auth TEXT NOT NULL DEFAULT '';
