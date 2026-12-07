-- Phase 51, gap G61: a per-user OAuth login (Phase 48) is a person's, and a
-- person is an (issuer, subject) since Phase 50. The connection kept only the
-- `sub`, so the same `sub` from another `delegation: user` issuer rode it, and
-- the unique index left that other person no login of their own. The issuer
-- is kept beside the user, and one login per target is per (issuer, subject).
-- Empty for the shared connection, and for a login connected before this
-- migration, which is read as the one user issuer while exactly one is declared
-- and serves nobody while several are.
ALTER TABLE credentials ADD COLUMN for_user_issuer TEXT NOT NULL DEFAULT '';
DROP INDEX credentials_oauth_login;
CREATE UNIQUE INDEX credentials_oauth_login ON credentials (target_id, for_user_issuer, for_user) WHERE kind = 'oauth_login';
