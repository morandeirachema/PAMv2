-- Audit of 2026-12-10. A rescue code (0086) and a remembered browser (0087)
-- were tied to a users row, and the people who sign in with a password and a
-- second factor are mostly a directory's, with no row: neither worked for
-- them. A second factor is kept by name with no such tie (mfa_enrollments),
-- and so are these now.
ALTER TABLE mfa_rescues   DROP CONSTRAINT IF EXISTS mfa_rescues_username_fkey;
ALTER TABLE mfa_remembers DROP CONSTRAINT IF EXISTS mfa_remembers_username_fkey;
-- A person's manager is a person (Phase 9 left the column as it was typed).
UPDATE users SET manager = lower(btrim(manager)) WHERE manager <> lower(btrim(manager));
-- A request still waiting or approved is state, not history: its requester is
-- found by name when the approval is used.
UPDATE access_requests SET requester = lower(btrim(requester))
 WHERE status IN ('pending', 'approved') AND requester <> lower(btrim(requester));
