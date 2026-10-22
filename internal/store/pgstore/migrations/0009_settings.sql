-- Phase 22: cluster-wide operational flags. The kill switch is one row here,
-- so every replica refuses or admits from the same truth within one request.
CREATE TABLE settings (
    key        TEXT        PRIMARY KEY,
    value      TEXT        NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
