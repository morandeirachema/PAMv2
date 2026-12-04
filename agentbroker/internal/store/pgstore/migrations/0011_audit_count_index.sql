-- Phase 24: the risk score counts primary-trail rows by actor and action over
-- a rolling window (CountAuditActions). The trail so far had only a ts index.
CREATE INDEX audit_events_actor_action_ts ON audit_events (actor, action, ts);
