-- PAMv2's Phase 33: just-in-time directory groups. An access request may ask
-- for membership of a directory group for its window instead of a connection
-- to a target: such a row has no target (target_id NULL) and names the group,
-- and its group_* columns are what PAMv2 did in the directory for it: the
-- group and the requester's own account as the directory named them when the
-- account was added, when it was added and taken out and why, and a change
-- the directory did not take, with when it is tried again. A row from before
-- this migration names a target and none of these: it reads as it did.
-- group_person_row says the requester had a row among PAMv2's people when they
-- asked, so that the row gone since is a person deleted.
ALTER TABLE access_requests ALTER COLUMN target_id DROP NOT NULL;

ALTER TABLE access_requests
    ADD COLUMN IF NOT EXISTS directory_group    TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS group_dn           TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS group_member_dn    TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS group_added_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS group_removed_at   TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS group_end_reason   TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS group_attempts     INTEGER     NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS group_next_attempt TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS group_last_error   TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS group_person_row   BOOLEAN     NOT NULL DEFAULT FALSE;

-- One subject: a target, or a group; never both, never neither.
ALTER TABLE access_requests DROP CONSTRAINT IF EXISTS access_requests_one_subject;
ALTER TABLE access_requests ADD CONSTRAINT access_requests_one_subject
    CHECK ((target_id IS NULL) <> (directory_group = ''));

-- The worker reads the requests for a group still open, every second.
CREATE INDEX IF NOT EXISTS access_requests_group_open_idx
    ON access_requests (id) WHERE directory_group <> '' AND group_removed_at IS NULL;

-- The latest reading of each group PAMv2 manages: how many members, how many
-- PAMv2 holds there, the members it did not put there, and the accounts it
-- holds there that the reading did not find (still held until their windows
-- end).
CREATE TABLE IF NOT EXISTS directory_group_reconciles (
    group_name    TEXT        PRIMARY KEY,
    group_dn      TEXT        NOT NULL,
    reconciled_at TIMESTAMPTZ NOT NULL,
    members       INTEGER     NOT NULL DEFAULT 0,
    held          INTEGER     NOT NULL DEFAULT 0,
    outside       TEXT[]      NOT NULL DEFAULT '{}',
    unseen        TEXT[]      NOT NULL DEFAULT '{}',
    error         TEXT        NOT NULL DEFAULT ''
);
