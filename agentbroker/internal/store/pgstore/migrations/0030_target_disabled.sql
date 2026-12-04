-- Phase 46: a stop for one target. While disabled_at is set the target is
-- absent for every agent, whatever grants name it; its credentials, grants
-- and pinned tools stay as they are, and enabling it clears the three columns.
-- disabled_by and disabled_reason say who stopped it and why.
ALTER TABLE targets ADD COLUMN disabled_at TIMESTAMPTZ;
ALTER TABLE targets ADD COLUMN disabled_by TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN disabled_reason TEXT NOT NULL DEFAULT '';
