-- Phase 60: no standing credential for SQL Server. A per-call login is
-- recorded here before it is created and the row deleted once the login is
-- dropped; a row left behind (a drop that failed, a call that never came
-- back) is dropped again by a sweep: SQL Server logins have no VALID UNTIL.
CREATE TABLE pending_drops (
    id            BIGSERIAL   PRIMARY KEY,
    target_id     BIGINT      NOT NULL,
    credential_id BIGINT      NOT NULL,
    login         TEXT        NOT NULL UNIQUE,
    call_id       TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts      INTEGER     NOT NULL DEFAULT 0,
    last_error    TEXT        NOT NULL DEFAULT '',
    last_try_at   TIMESTAMPTZ
);
