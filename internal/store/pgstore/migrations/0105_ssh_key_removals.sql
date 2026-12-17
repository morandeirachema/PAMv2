-- PAMv2's Phase 35: a standing key removed on a finding. One person asks to
-- remove one key, by fingerprint, from one account's file on a target;
-- another approves or refuses; PAMv2 removes exactly the lines holding it and
-- records what it did. At most one removal of a key from a file is open
-- (pending or approved) at a time.
CREATE TABLE IF NOT EXISTS ssh_key_removals (
    id           BIGSERIAL   PRIMARY KEY,
    target_id    BIGINT      NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    account      TEXT        NOT NULL,
    file         TEXT        NOT NULL,
    fingerprint  TEXT        NOT NULL,
    reason       TEXT        NOT NULL DEFAULT '',
    requested_by TEXT        NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by   TEXT        NOT NULL DEFAULT '',
    decided_at   TIMESTAMPTZ,
    state        TEXT        NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending', 'approved', 'refused', 'removed', 'failed')),
    result       TEXT        NOT NULL DEFAULT '',
    finished_at  TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS ssh_key_removals_open_idx ON ssh_key_removals (target_id, account, file, fingerprint)
    WHERE state IN ('pending', 'approved');
