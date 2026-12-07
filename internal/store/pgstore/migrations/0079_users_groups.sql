-- PAMv2 Phase 4, step 3: one table of people. A person's approver groups,
-- which the agent broker matches a policy rule's `approvers:` against, live
-- on the server's users row, where the agent broker's people move. The
-- server decides nothing on them.
ALTER TABLE users ADD COLUMN IF NOT EXISTS groups TEXT[] NOT NULL DEFAULT '{}';
