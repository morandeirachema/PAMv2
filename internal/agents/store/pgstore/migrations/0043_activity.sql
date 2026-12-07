-- Phase 59: what each agent uses. The activity map reads a period of the
-- chain by time, page by page (ListChainBetween); every earlier index leads
-- with the actor or the session.
CREATE INDEX chain_events_ts ON chain_events (ts, id);
-- What each agent has used, once per (agent, tool, target): the first use of
-- one, past the agent's learning period, is a signal (agent.first_use).
CREATE TABLE agent_usage (
    agent    TEXT        NOT NULL,
    tool     TEXT        NOT NULL,
    target   TEXT        NOT NULL DEFAULT '',
    first_at TIMESTAMPTZ NOT NULL,
    last_at  TIMESTAMPTZ NOT NULL,
    calls    BIGINT      NOT NULL DEFAULT 1,
    PRIMARY KEY (agent, tool, target)
);
