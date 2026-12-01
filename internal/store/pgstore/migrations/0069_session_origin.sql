-- Where a login was minted from (Phase 294): the client address as the server
-- resolved it and the client's User-Agent, so a person looking at a list of
-- logins can tell one from another. Nothing authorizes on either. Empty for
-- every existing row, which is the truth: it was not recorded.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS remote TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
