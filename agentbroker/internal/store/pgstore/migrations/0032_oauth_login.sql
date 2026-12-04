-- Phase 48: upstreams that need a login. PAMvMCP becomes the OAuth client of
-- an MCP server or an API that accepts only a user's consent.
--
-- An oauth_login credential keeps the refresh token (and the client secret,
-- when the client has one) in secret_enc like every other secret; these
-- columns are what is public about it: the authorization server's revocation
-- endpoint, the resource every token request names (RFC 8707), the session
-- user whose consent it is ('' for the connection every agent shares), and
-- when the consent was completed (NULL while the login is pending and the row
-- can open nothing).
ALTER TABLE credentials ADD COLUMN revoke_url TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN oauth_resource TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN for_user TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN connected_at TIMESTAMPTZ;
-- One login per target and user, whichever replica is asked.
CREATE UNIQUE INDEX credentials_oauth_login ON credentials (target_id, for_user) WHERE kind = 'oauth_login';

-- A target that takes each session user's own login (Phase 47 names the user).
ALTER TABLE targets ADD COLUMN user_login BOOLEAN NOT NULL DEFAULT false;

-- A login an administrator started and that waits for the authorization
-- server's callback. The `state` the callback presents is a bearer for that
-- one completion, so only its SHA-256 is kept; used_at is set by the one
-- conditional UPDATE that wins. The row holds no secret: the pending
-- credential does, sealed.
CREATE TABLE oauth_logins (
    state_hash    TEXT        PRIMARY KEY,
    credential_id BIGINT      NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
    started_by    TEXT        NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    used_at       TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX oauth_logins_expires ON oauth_logins (expires_at);
