-- PAMv2 Phase 9, finding CX: one name per person. This program's people are
-- the server's table (0054), which the server's migration 0083 renamed into
-- the one spelling (lower-case, no surrounding spaces); an agent's owner is
-- one of them, and is renamed the same way. A parked call's and a
-- delegation's owners are a record of who was accountable when it was made
-- and keep the name they were written with; every check that excludes a
-- person by them ignores the spelling already.
UPDATE agent_keys SET owner = lower(btrim(owner)) WHERE owner <> lower(btrim(owner));
