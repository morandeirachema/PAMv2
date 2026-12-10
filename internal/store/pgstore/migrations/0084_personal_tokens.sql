-- PAMv2 Phase 11: tokens a person makes for themselves. Each acts as its
-- owner (a users row, by its canonical name) with exactly their rights, always
-- expires, and is kept only as its SHA-256. A person's deletion takes their
-- tokens with them.
CREATE TABLE IF NOT EXISTS personal_tokens (
    id           BIGSERIAL   PRIMARY KEY,
    username     TEXT        NOT NULL REFERENCES users (username) ON DELETE CASCADE ON UPDATE CASCADE,
    name         TEXT        NOT NULL,
    token_hash   TEXT        NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    UNIQUE (username, name)
);
