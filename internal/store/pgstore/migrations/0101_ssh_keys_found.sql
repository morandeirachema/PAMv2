-- PAMv2's Phase 28: standing SSH keys, found. The latest scan of each target's
-- authorized_keys files, and the keys it found there: public material only (a
-- fingerprint, a type and size, the line's options and comment). A scan
-- replaces the one before; the trail keeps each scan's counts.
CREATE TABLE IF NOT EXISTS ssh_key_scans (
    target_id     BIGINT      PRIMARY KEY REFERENCES targets (id) ON DELETE CASCADE,
    scanned_at    TIMESTAMPTZ NOT NULL,
    credential_id BIGINT      NOT NULL,
    unreadable    TEXT[]      NOT NULL DEFAULT '{}',
    partial       BOOLEAN     NOT NULL DEFAULT FALSE,
    bad_lines     INTEGER     NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS discovered_ssh_keys (
    id             BIGSERIAL PRIMARY KEY,
    target_id      BIGINT    NOT NULL REFERENCES ssh_key_scans (target_id) ON DELETE CASCADE,
    account        TEXT      NOT NULL,
    privileged     BOOLEAN   NOT NULL DEFAULT FALSE,
    file           TEXT      NOT NULL,
    fingerprint    TEXT      NOT NULL,
    key_type       TEXT      NOT NULL,
    bits           INTEGER   NOT NULL DEFAULT 0,
    options        TEXT      NOT NULL DEFAULT '',
    comment        TEXT      NOT NULL DEFAULT '',
    from_limited   BOOLEAN   NOT NULL DEFAULT FALSE,
    command_limited BOOLEAN  NOT NULL DEFAULT FALSE,
    cert_authority BOOLEAN   NOT NULL DEFAULT FALSE,
    managed        TEXT      NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS discovered_ssh_keys_fingerprint_idx ON discovered_ssh_keys (fingerprint);
