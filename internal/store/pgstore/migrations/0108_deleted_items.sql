-- PAMv2's Phase 37: a deleted credential that can come back. With
-- PAM_DELETED_KEEP_DAYS, what is deleted from targets, credentials and
-- shared_accounts moves here in the same transaction. It is not marked deleted
-- where it was: every query that forgot the mark would be a way in.
--
-- body holds the rows as they were, without their envelopes, which are in
-- deleted_secrets, one row each, so that -rotate-kek can walk them. No foreign
-- key leads to the inventory: what these rows name is not there.
CREATE TABLE IF NOT EXISTS deleted_items (
    id             BIGSERIAL   PRIMARY KEY,
    kind           TEXT        NOT NULL CHECK (kind IN ('target', 'credential', 'shared_account')),
    ref_id         BIGINT      NOT NULL,
    name           TEXT        NOT NULL,
    target_id      BIGINT      NOT NULL DEFAULT 0,
    target         TEXT        NOT NULL DEFAULT '',
    safe_id        BIGINT,
    secret_type    TEXT        NOT NULL DEFAULT '',
    credentials    INTEGER     NOT NULL DEFAULT 0,
    deleted_by     TEXT        NOT NULL DEFAULT '',
    deleted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    keep_until     TIMESTAMPTZ NOT NULL,
    checked_out_by TEXT[]      NOT NULL DEFAULT '{}',
    lost           JSONB       NOT NULL DEFAULT '[]',
    body           JSONB       NOT NULL,
    removal_by     TEXT        NOT NULL DEFAULT '',
    removal_reason TEXT        NOT NULL DEFAULT '',
    removal_at     TIMESTAMPTZ,
    UNIQUE (kind, ref_id)
);
CREATE INDEX IF NOT EXISTS deleted_items_keep_until_idx ON deleted_items (keep_until);

CREATE TABLE IF NOT EXISTS deleted_secrets (
    id                BIGSERIAL PRIMARY KEY,
    item_id           BIGINT    NOT NULL REFERENCES deleted_items (id) ON DELETE CASCADE,
    source            TEXT      NOT NULL CHECK (source IN ('credentials', 'credential_secret_versions', 'shared_accounts')),
    ref_id            BIGINT    NOT NULL,
    target_id         BIGINT    NOT NULL DEFAULT 0,
    credential_id     BIGINT    NOT NULL DEFAULT 0,
    shared_account_id BIGINT,
    secret_enc        TEXT      NOT NULL,
    UNIQUE (item_id, source, ref_id)
);

-- When a credential came back and has not been checked since: its password may
-- have changed on the host meanwhile. A verification, or a new secret, clears it.
ALTER TABLE credentials     ADD COLUMN IF NOT EXISTS restored_at TIMESTAMPTZ;
ALTER TABLE shared_accounts ADD COLUMN IF NOT EXISTS restored_at TIMESTAMPTZ;
