-- A lock, a deactivation and an IP allowlist bind a person, not a spelling.
-- A directory or RADIUS sign-in is always named in lower case, and a local row
-- keeps the capitals it was created with (SCIM, POST /api/users), so the
-- resolver now looks a session's user up ignoring case (ListUsersNamed). It
-- does that on every request that presents a session token; this index keeps
-- the lookup an index scan. No row is changed and no name is rewritten.
CREATE INDEX IF NOT EXISTS users_username_lower_idx ON users (lower(username));
