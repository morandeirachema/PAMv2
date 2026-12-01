-- Workload identity for applications (Phase 303): an application can be
-- bound to the `sub` of a short-lived OIDC token from the deployment's
-- trusted issuer instead of holding a bearer key. '' for every existing row
-- — they keep authenticating with their key. A subject names at most one
-- application, so a token can never resolve to two identities.
ALTER TABLE app_keys ADD COLUMN IF NOT EXISTS oidc_subject TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS app_keys_oidc_subject_idx ON app_keys (oidc_subject) WHERE oidc_subject <> '';
