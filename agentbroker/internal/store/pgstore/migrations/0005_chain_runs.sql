-- Phase 11: index a run (the agent's MCP session) and its declared client on
-- the chain so one conversation can be reconstructed without parsing details.
-- Neither column is covered by the HMAC; the covered detail carries the same
-- values quoted, so a disagreeing column is an edit.
ALTER TABLE chain_events ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE chain_events ADD COLUMN client TEXT NOT NULL DEFAULT '';
CREATE INDEX chain_events_session ON chain_events (session_id, id);
