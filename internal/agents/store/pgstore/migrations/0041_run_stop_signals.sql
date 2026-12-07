-- Phase 57: ending a session from outside.
--
-- A run an approver or administrator stopped: its calls are refused, its
-- parked calls withdrawn, the delegations minted in it revoked, and its
-- resume tokens collect nothing. run_id is a session id or a modern run.
CREATE TABLE stopped_runs (
    run_id     TEXT        PRIMARY KEY,
    stopped_by TEXT        NOT NULL,
    reason     TEXT        NOT NULL,
    stopped_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What an identity provider said about one of its subjects (OpenID Shared
-- Signals): a person behind sessions, or an agent's workload subject. Tokens
-- issued before not_before are refused (CAEP session-revoked,
-- credential-change); a disabled subject is refused until it is enabled
-- (RISC account-disabled, account-enabled); a purged one for good.
CREATE TABLE subject_signals (
    issuer     TEXT        NOT NULL,
    subject    TEXT        NOT NULL,
    not_before TIMESTAMPTZ,
    disabled   BOOLEAN     NOT NULL DEFAULT FALSE,
    purged     BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject)
);

-- A Security Event Token is acted on once: its jti, per issuer, until the
-- sweep forgets it past the window a SET is accepted in.
CREATE TABLE spent_sets (
    issuer  TEXT        NOT NULL,
    jti     TEXT        NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, jti)
);
CREATE INDEX spent_sets_seen ON spent_sets (seen_at);
