-- Recording collections (Phase 295): a named set of session recordings with
-- its own readers, so an investigator or an external auditor can be given the
-- evidence for one case instead of the estate-wide read_audit capability.
-- A member replays exactly the recordings the collection names, and only
-- until expires_at when one is set. Recordings are named, not copied: the
-- name is the file under PAM_RECORDING_DIR, and it deliberately has no
-- foreign key — a recording is a file, and pruning one must not be blocked
-- by, or silently edit, the record of what was once evidence.
CREATE TABLE IF NOT EXISTS recording_collections (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS recording_collection_items (
    collection_id BIGINT NOT NULL REFERENCES recording_collections(id) ON DELETE CASCADE,
    recording     TEXT NOT NULL,
    added_by      TEXT NOT NULL DEFAULT '',
    added_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, recording)
);
CREATE TABLE IF NOT EXISTS recording_collection_members (
    collection_id BIGINT NOT NULL REFERENCES recording_collections(id) ON DELETE CASCADE,
    username      TEXT NOT NULL,
    added_by      TEXT NOT NULL DEFAULT '',
    added_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, username)
);
-- "Which collections is this person in" is the read every member request makes.
CREATE INDEX IF NOT EXISTS recording_collection_members_username_idx ON recording_collection_members (username);
