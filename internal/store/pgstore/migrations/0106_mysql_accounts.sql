-- PAMv2's Phase 34: MySQL accounts made per session. Each account PAMv2 makes
-- on a mysql target, for one person's session or one agent's call, is recorded
-- here before it is made and deleted once it is dropped. seen_at is the last
-- beat of the session or call that holds it; the sweep drops a row's account
-- only once nobody alive has beaten it for a lease. No foreign key: the row
-- of an account that could not be dropped outlives its target and its
-- credential, and says so, until somebody drops the account.
CREATE TABLE IF NOT EXISTS mysql_accounts (
    id            BIGSERIAL   PRIMARY KEY,
    target_id     BIGINT      NOT NULL,
    target        TEXT        NOT NULL DEFAULT '',
    credential_id BIGINT      NOT NULL,
    account       TEXT        NOT NULL UNIQUE,
    host          TEXT        NOT NULL,
    template      TEXT        NOT NULL,
    addr          TEXT        NOT NULL DEFAULT '',
    tls           TEXT        NOT NULL DEFAULT '',
    holder        TEXT        NOT NULL,
    actor         TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts      INTEGER     NOT NULL DEFAULT 0,
    last_error    TEXT        NOT NULL DEFAULT '',
    tried_at      TIMESTAMPTZ
);
