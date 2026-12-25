-- A target that requires a grant (finding FZ). With PAM_REQUIRE_TARGET_GRANT
-- off, a target with no grants is open to everyone who may connect, so a grant
-- PAMv2 removed by itself (an expired one swept, one scoped to a credential
-- that was deleted) opened the target it had closed. The deletion now sets
-- this column in its own transaction, and an administrator can set or clear it.
-- FALSE for every existing row: nothing says which of the targets without a
-- grant today were meant to be open. deploy/UPGRADING.md has the query that
-- finds the ones that may not have been.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS require_grant BOOLEAN NOT NULL DEFAULT FALSE;
