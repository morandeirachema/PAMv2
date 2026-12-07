-- Phase 62: tokens read exactly. A token an issuer mints for a person may
-- name the agent acting for them at another issuer (`act.iss`, the OAuth
-- actor profile): the agent is then that issuer's subject, and the same name
-- at the token's own issuer is somebody else. The binding gains the actor's
-- issuer ('' = the token's own, which is every binding from before), and one
-- live binding is per (issuer, actor issuer, subject).
ALTER TABLE agent_keys ADD COLUMN actor_issuer TEXT NOT NULL DEFAULT '';
DROP INDEX agent_keys_binding;
CREATE UNIQUE INDEX agent_keys_binding ON agent_keys (issuer, actor_issuer, subject)
    WHERE issuer <> '' AND retired_at IS NULL;

-- The actors a token's authority passed through before the agent (the `act`
-- nested inside `act`) ride with the call like its user does: a JSON list,
-- most recent first, '' for none. A parked call writes them on the rows of
-- its decision, and a delegation hands them to the child. A record, never a
-- decision.
ALTER TABLE parked_calls ADD COLUMN actors TEXT NOT NULL DEFAULT '';
ALTER TABLE delegations ADD COLUMN actors TEXT NOT NULL DEFAULT '';
