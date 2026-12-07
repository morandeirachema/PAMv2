-- PAMv2's Phase 3, step 4: the inventory both programs share. The server's
-- targets, credentials and target_grants gain the columns the agent broker
-- keeps on its own, empty on every row the server writes, so the agent broker
-- can move its rows in. Nothing the server reads or writes changes: every
-- statement it runs on these tables names its columns. The agent broker's kind
-- of target is this table's protocol and its kind of credential this table's
-- secret_type; its granted_by is created_by, and a grant to an agent is a
-- grant whose subject_type is agent, which no person's subject ever matches.
ALTER TABLE targets
    ADD COLUMN IF NOT EXISTS url             TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS database        TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS allow           TEXT[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS ca              TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS user_login      BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS disabled_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS disabled_by     TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS disabled_reason TEXT    NOT NULL DEFAULT '';

ALTER TABLE credentials
    ADD COLUMN IF NOT EXISTS header_name     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS token_url       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_id       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope           TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS public_key      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS template        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS revoke_url      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS oauth_resource  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS for_user        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS connected_at    TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS for_user_issuer TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auth_issuer     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS registration    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope_challenge TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_auth     TEXT NOT NULL DEFAULT '';

ALTER TABLE target_grants
    ADD COLUMN IF NOT EXISTS created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN IF NOT EXISTS justification TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_used_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS namespaces    TEXT[]      NOT NULL DEFAULT '{}';
