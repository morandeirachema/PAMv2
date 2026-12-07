-- PAMv2 Phase 5, step 5b: a grant to an AI agent has a subject type of its
-- own on the server's grants, "agent", and a person's ("user") no longer
-- names an agent: the two vocabularies are disjoint, so a person and an agent
-- of the same name hold nothing of each other's. Until now the server's door
-- read a person's grant naming one of this program's agents as that agent's;
-- each such grant becomes the agent's here, keeping its scope, bounds and
-- rights. A name a person of the server also holds is left as theirs (the
-- agent was never meant to hold a person's grant), and a grant the agent
-- already holds the same way makes the person's copy redundant.
DELETE FROM public.target_grants g
 WHERE g.subject_type = 'user'
   AND EXISTS (SELECT 1 FROM agent_keys k WHERE k.name = g.subject)
   AND NOT EXISTS (SELECT 1 FROM public.users u WHERE lower(u.username) = lower(g.subject))
   AND EXISTS (SELECT 1 FROM public.target_grants a
                WHERE a.target_id = g.target_id AND a.subject_type = 'agent' AND a.subject = g.subject
                  AND COALESCE(a.credential_id, 0) = COALESCE(g.credential_id, 0));

UPDATE public.target_grants g SET subject_type = 'agent'
 WHERE g.subject_type = 'user'
   AND EXISTS (SELECT 1 FROM agent_keys k WHERE k.name = g.subject)
   AND NOT EXISTS (SELECT 1 FROM public.users u WHERE lower(u.username) = lower(g.subject));
