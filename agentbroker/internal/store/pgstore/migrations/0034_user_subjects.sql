-- Phase 50: the person behind a session, by who they are. Phase 47 names the
-- human behind a session by the token's `sub` and four-eyes compares that
-- string with a PAMvMCP username, which an identity provider whose subjects
-- are opaque ids never matches. A row here binds a PAMvMCP human to one
-- subject of one `delegation: user` issuer; four-eyes then refuses that human
-- the calls made for them. One (issuer, subject) names one human; a human may
-- hold several. A deleted user's bindings go with them, so a username created
-- again later inherits nobody's.
CREATE TABLE user_subjects (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer     TEXT        NOT NULL,
    subject    TEXT        NOT NULL,
    created_by TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX user_subjects_user ON user_subjects (user_id);

-- The issuer of the session's user rides beside the `sub` (for_user, Phase
-- 47) wherever the user does: a parked call keeps it until it is decided, a
-- delegation carries it to the child. Empty for an agent acting on its own
-- and for rows written before this migration, which four-eyes judges as
-- Phase 47 did, by the name alone.
ALTER TABLE parked_calls ADD COLUMN for_user_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE delegations ADD COLUMN for_user_issuer TEXT NOT NULL DEFAULT '';
