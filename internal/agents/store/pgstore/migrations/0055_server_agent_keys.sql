-- PAMv2 Phase 5, step 4: one table of agent keys. The server's own broker
-- gave way to the agent broker, and the keys of its agents join this
-- program's, so an agent keeps the token it has: both programs hash a token
-- the same way (hex SHA-256). The move stops, naming the keys, on any this
-- program would not have made: a name an agent or a person here holds, a name
-- its rules refuse or keep for themselves, a name the server holds twice (a
-- revoked key and its successor), no owner to hold accountable, or a token
-- another key has. Nothing moves until they are settled. A key its owner
-- stopped there stays stopped here: one quarantined, or with a budget of zero
-- calls a day (the server's hard stop), moves disabled, and its purpose says
-- why. The server's other tables of that broker stay, unread.
DO $$
DECLARE refused text;
BEGIN
    IF to_regclass('public.agent_keys') IS NULL THEN
        RETURN;
    END IF;
    SELECT string_agg(DISTINCT s.name, ', ') INTO refused
      FROM public.agent_keys s
     WHERE s.name !~ '^[a-z0-9][a-z0-9-]{0,62}$'
        OR lower(s.name) IN ('admin', 'approver', 'auditor', 'agent', 'system', 'bootstrap', 'anonymous')
        OR s.owner = ''
        OR (SELECT count(*) FROM public.agent_keys d WHERE lower(d.name) = lower(s.name)) > 1
        OR EXISTS (SELECT 1 FROM agent_keys b WHERE lower(b.name) = lower(s.name) OR b.token_hash = s.token_hash)
        OR EXISTS (SELECT 1 FROM public.users u WHERE lower(u.username) = lower(s.name));
    IF refused IS NOT NULL THEN
        RAISE EXCEPTION 'the server''s agent keys % cannot join the agent broker''s: rename each, give it an owner, or delete the one that is not wanted, in the server''s table, first (deploy/UPGRADING.md, Phase 5)', refused;
    END IF;
    INSERT INTO agent_keys (name, owner, token_hash, disabled, expires_at, last_used_at, created_at, purpose)
    SELECT s.name, s.owner, s.token_hash, s.disabled OR q.stopped OR coalesce(s.budget_per_day, -1) = 0,
           s.expires_at, s.last_used_at, s.created_at,
           'moved from the server''s own broker' || CASE
               WHEN q.stopped THEN ', where it was quarantined'
               WHEN s.budget_per_day = 0 THEN ', where its budget was zero calls a day'
               ELSE '' END
      FROM public.agent_keys s
      CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM public.agent_quarantine x
                                          WHERE lower(x.subject) = lower(s.name)) AS stopped) q
     ORDER BY s.id;
    DROP TABLE public.agent_keys CASCADE;
END $$;
