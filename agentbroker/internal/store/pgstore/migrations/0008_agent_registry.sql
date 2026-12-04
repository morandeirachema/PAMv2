-- Phase 19: the agent registry. Context an administrator records about an
-- agent (what it is for, which client family runs it, where it lives) and the
-- terminal lifecycle state. A retired row stays: the unique lower(name) index
-- keeps the name from being reused and the trail keeps its subject.
ALTER TABLE agent_keys
    ADD COLUMN purpose     TEXT        NOT NULL DEFAULT '',
    ADD COLUMN kind        TEXT        NOT NULL DEFAULT '',
    ADD COLUMN environment TEXT        NOT NULL DEFAULT '',
    ADD COLUMN retired_at  TIMESTAMPTZ;
