-- Phase 23: time-bound grants. A just-in-time grant carries its expiry, who
-- issued it (an administrator, an approver, or policy:<rule>) and the
-- requester's justification; last_used_at is stamped at most once a minute.
-- A standing grant keeps expires_at NULL. The index serves the minute sweep.
ALTER TABLE target_grants
    ADD COLUMN expires_at    TIMESTAMPTZ,
    ADD COLUMN granted_by    TEXT        NOT NULL DEFAULT '',
    ADD COLUMN justification TEXT        NOT NULL DEFAULT '',
    ADD COLUMN last_used_at  TIMESTAMPTZ;
CREATE INDEX target_grants_expires_at ON target_grants (expires_at) WHERE expires_at IS NOT NULL;
