-- Phase 9: parked calls and decided outcomes move from one replica's memory
-- into the store, so any replica can list, decide, withdraw, sweep or hand back
-- a call. Outcomes are vault envelopes: a result may carry command output.
CREATE TABLE parked_calls (
    call_id       TEXT        PRIMARY KEY,
    agent         TEXT        NOT NULL,
    owner         TEXT        NOT NULL,
    key_id        BIGINT      NOT NULL DEFAULT 0,
    subject       TEXT        NOT NULL DEFAULT '',
    session_id    TEXT        NOT NULL DEFAULT '',
    client        TEXT        NOT NULL DEFAULT '',
    tool          TEXT        NOT NULL,
    args          JSONB       NOT NULL,
    rule_id       TEXT        NOT NULL DEFAULT '',
    reason        TEXT        NOT NULL DEFAULT '',
    scope         TEXT        NOT NULL DEFAULT '',
    approvers     TEXT[]      NOT NULL DEFAULT '{}',
    jti           TEXT        NOT NULL DEFAULT '',
    requested_at  TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX parked_calls_expires ON parked_calls (expires_at);

CREATE TABLE call_outcomes (
    call_id     TEXT        PRIMARY KEY,
    sealed      TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX call_outcomes_expires ON call_outcomes (expires_at);
