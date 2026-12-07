-- PAMv2 Phase 4, step 3: one table of people. This program's people live in
-- the server's users table (public.users), which carries their approver
-- groups since the server's migration 0079. They move there only with an
-- operator's consent, through `-merge-people` (pam-broker's until PAMv2's
-- Phase 7, pam-server's since), which empties this
-- table: merging them silently would widen what people may do in both
-- programs. Until it is empty this migration refuses, and the agent broker
-- does not start.
DO $$
DECLARE n bigint;
BEGIN
    SELECT count(*) INTO n FROM users;
    IF n > 0 THEN
        RAISE EXCEPTION 'the agent broker''s % people have not moved into the server''s table of people: see who would gain what with pam-server -merge-people (deploy/UPGRADING.md, Phase 4)', n;
    END IF;
END $$;

-- An empty table holds nobody: it goes, and the proofs of who holds which
-- provider subject, and the sign-ins under way, belong to the server's people.
DROP TABLE users CASCADE;

ALTER TABLE user_subjects ADD CONSTRAINT user_subjects_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE CASCADE;
ALTER TABLE signin_states ADD CONSTRAINT signin_states_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES public.users (id) ON DELETE CASCADE;
