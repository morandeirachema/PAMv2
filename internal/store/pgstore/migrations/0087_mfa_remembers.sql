-- PAMv2 Phase 12: a window in which a second factor is not asked again
-- (PAM_MFA_REMEMBER_MIN, off by default). After a sign-in that proved a factor,
-- the browser is handed a token, kept here as its SHA-256; within the window
-- a sign-in by the same person that presents it skips the factor. Never for
-- break-glass, an approval or a per-session ticket, which ask their own.
CREATE TABLE IF NOT EXISTS mfa_remembers (
    token_hash TEXT        PRIMARY KEY,
    username   TEXT        NOT NULL REFERENCES users (username) ON DELETE CASCADE ON UPDATE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS mfa_remembers_expires_idx ON mfa_remembers (expires_at);
