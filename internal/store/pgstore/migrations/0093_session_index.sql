-- PAMv2's Phase 17: the record, searched. One row per person's session and
-- per agent's run (store.SessionRecord), kept as the trail is written, so a
-- search reads this table and not the trail from its start. through is the
-- last trail row applied: the store applies every row after it when it opens,
-- which builds the index from a trail written before this migration.
CREATE TABLE IF NOT EXISTS session_index (
    id             BIGSERIAL   PRIMARY KEY,
    kind           TEXT        NOT NULL CHECK (kind IN ('person', 'agent')),
    actor          TEXT        NOT NULL,
    target         TEXT        NOT NULL DEFAULT '',
    protocol       TEXT        NOT NULL DEFAULT '',
    run            TEXT        NOT NULL DEFAULT '',
    started_at     TIMESTAMPTZ NOT NULL,
    ended_at       TIMESTAMPTZ,
    outcome        TEXT        NOT NULL,
    recorded       BOOLEAN     NOT NULL DEFAULT false,
    calls          INTEGER     NOT NULL DEFAULT 0,
    first_event_id BIGINT      NOT NULL,
    last_event_id  BIGINT      NOT NULL
);
CREATE INDEX IF NOT EXISTS session_index_actor_idx ON session_index (lower(actor), id DESC);
CREATE INDEX IF NOT EXISTS session_index_target_idx ON session_index (lower(target), id DESC);
CREATE INDEX IF NOT EXISTS session_index_started_idx ON session_index (started_at);
CREATE INDEX IF NOT EXISTS session_index_open_idx ON session_index (actor, lower(target)) WHERE kind = 'person';
CREATE INDEX IF NOT EXISTS session_index_run_idx ON session_index (actor, run) WHERE kind = 'agent';

CREATE TABLE IF NOT EXISTS session_index_state (
    one     BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    through BIGINT  NOT NULL DEFAULT 0
);
INSERT INTO session_index_state (one, through) VALUES (true, 0) ON CONFLICT DO NOTHING;
