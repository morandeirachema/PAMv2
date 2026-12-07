-- Phase 13 (gap G1): the full arguments of every brokered call, keyed by the
-- SHA-256 of their canonical JSON. The chain row carries args_sha256, so the
-- detail's bounded prefix can be expanded and verified. Identical argument
-- sets share one row; the table is append-only.
CREATE TABLE call_args (
    hash        TEXT        PRIMARY KEY,
    args        JSONB       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
