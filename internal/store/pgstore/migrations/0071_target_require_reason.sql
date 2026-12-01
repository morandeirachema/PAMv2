-- A typed justification before a session (Phase 301): a target flag that
-- makes every door refuse to open a session to it without a reason, which is
-- then written to the audit trail with the session. FALSE for every existing
-- row, so nothing starts asking when this runs.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS require_reason BOOLEAN NOT NULL DEFAULT FALSE;
