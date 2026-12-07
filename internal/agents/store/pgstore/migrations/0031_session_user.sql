-- Phase 47: the human behind a session. A token an issuer declared
-- `delegation: user` minted for an agent names a human in `sub`; a call that
-- session parks keeps that human until it is decided (the decision's rows
-- carry it and that human may not approve it), and a delegation minted in that
-- session carries it to the child. Empty for an agent acting on its own.
-- The column is for_user, not session_user: SESSION_USER is a reserved word in
-- PostgreSQL and, unquoted in a select list, is the database login.
ALTER TABLE parked_calls ADD COLUMN for_user TEXT NOT NULL DEFAULT '';
ALTER TABLE delegations ADD COLUMN for_user TEXT NOT NULL DEFAULT '';
