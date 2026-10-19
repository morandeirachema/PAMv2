-- PAMvMCP schema, migration 0001. Applied once by pgstore at startup under an
-- advisory lock; later changes are new numbered files, never edits to this one.
-- Names are unique case-insensitively (the console and the policy file treat
-- "Web-01" and "web-01" as one thing), hence the lower() indexes.

CREATE TABLE targets (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    host        TEXT        NOT NULL DEFAULT '',
    port        INTEGER     NOT NULL DEFAULT 0,
    url         TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX targets_name_lower ON targets (lower(name));

-- secret_enc is the vault envelope; the database never holds a plaintext.
CREATE TABLE credentials (
    id          BIGSERIAL PRIMARY KEY,
    target_id   BIGINT      NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    username    TEXT        NOT NULL DEFAULT '',
    kind        TEXT        NOT NULL,
    header_name TEXT        NOT NULL DEFAULT '',
    secret_enc  TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX credentials_target ON credentials (target_id);

-- token_hash is the SHA-256 of the agent's bearer; the bearer itself is never stored.
CREATE TABLE agent_keys (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT        NOT NULL,
    owner        TEXT        NOT NULL,
    token_hash   TEXT        NOT NULL UNIQUE,
    disabled     BOOLEAN     NOT NULL DEFAULT false,
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX agent_keys_name_lower ON agent_keys (lower(name));

CREATE TABLE target_grants (
    id          BIGSERIAL PRIMARY KEY,
    target_id   BIGINT      NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    agent       TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target_id, agent)
);
CREATE INDEX target_grants_agent ON target_grants (agent);

CREATE TABLE users (
    id          BIGSERIAL PRIMARY KEY,
    username    TEXT        NOT NULL,
    role        TEXT        NOT NULL,
    groups      TEXT[]      NOT NULL DEFAULT '{}',
    token_hash  TEXT        NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_username_lower ON users (lower(username));

CREATE TABLE audit_events (
    id      BIGSERIAL PRIMARY KEY,
    ts      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor   TEXT        NOT NULL,
    action  TEXT        NOT NULL,
    detail  TEXT        NOT NULL
);
CREATE INDEX audit_events_ts ON audit_events (ts DESC);

-- The broker's hash chain. prev_hash is derivable (the previous row's hmac) and
-- kept for forensics; hmac covers prev_hash || canonical(event).
CREATE TABLE chain_events (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor         TEXT        NOT NULL,
    on_behalf_of  TEXT        NOT NULL DEFAULT '',
    action        TEXT        NOT NULL,
    detail        TEXT        NOT NULL,
    scope         TEXT        NOT NULL DEFAULT '',
    prev_hash     BYTEA       NOT NULL,
    hmac          BYTEA       NOT NULL
);

CREATE TABLE resume_tokens (
    jti         TEXT        PRIMARY KEY,
    call_id     TEXT        NOT NULL,
    subject     TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);

CREATE TABLE upstream_pins (
    target_id     BIGINT      NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    tool_name     TEXT        NOT NULL,
    hash          TEXT        NOT NULL,
    description   TEXT        NOT NULL,
    input_schema  JSONB       NOT NULL,
    pinned_at     TIMESTAMPTZ NOT NULL,
    pinned_by     TEXT        NOT NULL,
    PRIMARY KEY (target_id, tool_name)
);

-- Vault-sealed long-lived keys under shared custody (chain HMAC key, signer seed).
CREATE TABLE key_material (
    name   TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
