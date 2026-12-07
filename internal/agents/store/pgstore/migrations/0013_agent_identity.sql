-- Phase 26: workload identity. An agent may be bound to a token issuer and
-- subject instead of holding a static key; its token_hash is the sentinel
-- 'bound:<id>' (never a SHA-256 hex). One live binding per (issuer, subject):
-- a retired row keeps its binding for the record but releases the pair.
ALTER TABLE agent_keys
    ADD COLUMN issuer  TEXT NOT NULL DEFAULT '',
    ADD COLUMN subject TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX agent_keys_binding ON agent_keys (issuer, subject)
    WHERE issuer <> '' AND retired_at IS NULL;
