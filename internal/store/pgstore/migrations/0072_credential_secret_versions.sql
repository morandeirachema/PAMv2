-- Secret history (Phase 302, PAM_SECRET_VERSIONS): the last few secrets a
-- credential held, kept exactly as they sat in credentials.secret_enc — the
-- same KEK envelope and the same AAD — so a rotation that locked an account
-- out can be undone from the vault. Rows are written only when the setting
-- is on, pruned to its count per credential, and go with their credential.
-- target_id is stored so a KEK rotation can rebuild each row's AAD without a
-- join; it has no foreign key of its own because the credential's cascade
-- already removes the row when its target goes.
CREATE TABLE IF NOT EXISTS credential_secret_versions (
    id            BIGSERIAL PRIMARY KEY,
    credential_id BIGINT NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
    target_id     BIGINT NOT NULL,
    secret_enc    TEXT NOT NULL,
    replaced_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    replaced_by   TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT 'rotate' CHECK (reason IN ('rotate', 'restore'))
);
CREATE INDEX IF NOT EXISTS credential_secret_versions_credential_idx ON credential_secret_versions (credential_id, id DESC);
