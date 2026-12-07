-- Phase 8: the per-agent daily budget counts an actor's executed/resumed chain
-- events over a rolling day on every brokered call; this index keeps that count
-- from scanning the whole chain.
CREATE INDEX chain_events_actor_action_ts ON chain_events (actor, action, ts);
