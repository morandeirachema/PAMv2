-- Phase 55: the run of a modern (MCP 2026-07-28) request made with a static
-- key. Such a request has no session; its run is the key and the client it
-- declares, cut when neither is seen for an idle time. run_key is a keyed
-- digest of that pair, never the key itself; run_id is the run's name, which
-- every row of the run carries in its session_id. A token's run lasts as long
-- as the token and is kept nowhere.
CREATE TABLE modern_runs (
    run_key TEXT        PRIMARY KEY,
    run_id  TEXT        NOT NULL,
    last_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX modern_runs_last ON modern_runs (last_at);
