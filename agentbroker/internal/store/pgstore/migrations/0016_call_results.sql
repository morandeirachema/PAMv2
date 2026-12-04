-- Phase 32: session recording. An executed call's result, exactly as the agent
-- received it (after redaction and the result cap), retained for auditors for
-- PAM_RESULT_RETENTION_DAYS. `sealed` is a vault envelope under
-- CallResultAAD(call_id, session_id), so a row moved to another run fails to
-- open; result_sha256 / result_bytes describe the same bytes the executed chain
-- row does. Off by default: nothing is written while retention is 0.
CREATE TABLE call_results (
    call_id        TEXT        PRIMARY KEY,
    session_id     TEXT        NOT NULL,
    agent          TEXT        NOT NULL,
    tool           TEXT        NOT NULL,
    result_sha256  TEXT        NOT NULL,
    result_bytes   INTEGER     NOT NULL,
    sealed         TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL
);
CREATE INDEX call_results_expires ON call_results (expires_at);
