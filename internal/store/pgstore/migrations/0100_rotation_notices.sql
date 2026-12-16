-- PAMv2's Phase 26: a rotation tells who depends on it. A subscription is an
-- address an administrator asked to be told when a credential rotates, of one
-- target or of every target a label selector matches; secret_enc is the secret
-- the receiver shares to verify a notice, sealed by the vault under the row's
-- id. A notice is written in the same transaction as the rotation it tells of
-- (RotateCredentialSecret, SwapCredentialSecret), and sent afterwards by one
-- replica, again and again until it is delivered or given up on. It holds the
-- target's name and the account's as they were, so it reads the same after
-- either is gone, and never a secret.
CREATE TABLE IF NOT EXISTS rotation_subscriptions (
    id         BIGSERIAL   PRIMARY KEY,
    name       TEXT        NOT NULL UNIQUE,
    url        TEXT        NOT NULL,
    target_id  BIGINT      REFERENCES targets (id) ON DELETE CASCADE,
    selector   TEXT        NOT NULL DEFAULT '',
    secret_enc TEXT        NOT NULL DEFAULT '',
    created_by TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((target_id IS NOT NULL) <> (selector <> ''))
);

CREATE TABLE IF NOT EXISTS rotation_notices (
    id              BIGSERIAL   PRIMARY KEY,
    subscription_id BIGINT      NOT NULL REFERENCES rotation_subscriptions (id) ON DELETE CASCADE,
    credential_id   BIGINT      NOT NULL,
    target_id       BIGINT      NOT NULL,
    target          TEXT        NOT NULL,
    username        TEXT        NOT NULL,
    shared_account  TEXT        NOT NULL DEFAULT '',
    rotated_at      TIMESTAMPTZ NOT NULL,
    cause           TEXT        NOT NULL,
    attempts        INTEGER     NOT NULL DEFAULT 0,
    next_attempt    TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    gave_up_at      TIMESTAMPTZ,
    last_error      TEXT        NOT NULL DEFAULT ''
);
-- What the sender asks for: the open notices that are due.
CREATE INDEX IF NOT EXISTS rotation_notices_due_idx ON rotation_notices (next_attempt) WHERE delivered_at IS NULL AND gave_up_at IS NULL;
