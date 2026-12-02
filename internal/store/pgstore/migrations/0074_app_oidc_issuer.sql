-- Several trusted workload issuers (Phase 314): an application is bound to an
-- issuer AND a subject, because two issuers can issue the same subject — two
-- Kubernetes clusters both have system:serviceaccount:ci:deploy. An empty
-- issuer is a binding made before this migration, when there was one issuer;
-- the API reads it as the first issuer configured, and stores the issuer
-- explicitly on every binding made from now on.
ALTER TABLE app_keys ADD COLUMN IF NOT EXISTS oidc_issuer TEXT NOT NULL DEFAULT '';
DROP INDEX IF EXISTS app_keys_oidc_subject_idx;
CREATE UNIQUE INDEX IF NOT EXISTS app_keys_oidc_issuer_subject_idx ON app_keys (oidc_issuer, oidc_subject) WHERE oidc_subject <> '';
