-- PAMv2 Phase 5, step 5c: one OAuth login per target and person, as the agent
-- broker's own table held it (its migration 0035), now that its credentials
-- are rows of this table.
CREATE UNIQUE INDEX IF NOT EXISTS credentials_oauth_login
    ON credentials (target_id, for_user_issuer, for_user) WHERE secret_type = 'oauth_login';
