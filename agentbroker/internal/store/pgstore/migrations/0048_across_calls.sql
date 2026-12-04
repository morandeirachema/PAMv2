-- Phase 64: policy across calls.
--
-- A rule's budget is spent before the call it lets through, by one statement
-- that counts and bounds at once, so two replicas cannot both take the last
-- call of a window. The key names what is counted (an agent's calls under a
-- rule, or of a tool) and the window starts on a multiple of its length.
CREATE TABLE rule_budgets (
    key          TEXT        NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    used         INTEGER     NOT NULL,
    PRIMARY KEY (key, window_start)
);

-- A run that has executed a tool whose output nobody vouches for: from then
-- on its privileged calls need a human. The first tool that tainted it is
-- kept, for the record of why; a run is tainted once and stays so.
CREATE TABLE tainted_runs (
    run_id     TEXT        PRIMARY KEY,
    agent      TEXT        NOT NULL,
    tool       TEXT        NOT NULL,
    call_id    TEXT        NOT NULL,
    tainted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
