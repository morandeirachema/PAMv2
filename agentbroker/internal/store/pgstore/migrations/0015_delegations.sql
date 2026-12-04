-- Phase 31: delegation chains. An orchestrating agent mints a short-lived
-- bearer for a registered child agent, narrowed to tools the parent may call.
-- The bearer is stored only as its SHA-256; parent_delegation links a nested
-- delegation to the one its parent held (0 for a root delegation), so the
-- verifier can walk the ancestry on every request. A parked call made under a
-- delegation keeps the chain and every owner along it for four-eyes.
CREATE TABLE delegations (
    id                BIGSERIAL   PRIMARY KEY,
    token_hash        TEXT        NOT NULL UNIQUE,
    parent            TEXT        NOT NULL,
    parent_delegation BIGINT      NOT NULL DEFAULT 0,
    child             TEXT        NOT NULL,
    tools             TEXT[]      NOT NULL DEFAULT '{}',
    actor_chain       TEXT        NOT NULL,
    root_owner        TEXT        NOT NULL,
    call_id           TEXT        NOT NULL DEFAULT '',
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    revoked_by        TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX delegations_expires ON delegations (expires_at);

ALTER TABLE parked_calls
    ADD COLUMN actor_chain TEXT   NOT NULL DEFAULT '',
    ADD COLUMN owners      TEXT[] NOT NULL DEFAULT '{}';
