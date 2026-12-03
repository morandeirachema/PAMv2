-- Shared-secret account groups (Phase 315, after Idira's September-October
-- 2026 updates: "rotate shared secrets as account groups"). Some accounts
-- share one password by design: the same break-glass local administrator on
-- every node of a cluster, a service account replicated across hosts. A
-- group rotates them together to one new secret, so they never drift apart.
-- A credential belongs to at most one group; it leaves its group when it is
-- deleted, and a group's members leave with the group.
CREATE TABLE IF NOT EXISTS credential_groups (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS credential_group_members (
    group_id      BIGINT NOT NULL REFERENCES credential_groups(id) ON DELETE CASCADE,
    credential_id BIGINT NOT NULL UNIQUE REFERENCES credentials(id) ON DELETE CASCADE,
    added_by      TEXT NOT NULL DEFAULT '',
    added_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, credential_id)
);
