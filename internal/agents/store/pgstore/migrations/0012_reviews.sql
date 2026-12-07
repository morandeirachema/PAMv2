-- Phase 25: access reviews. Findings are computed from the inventory on every
-- read and never stored; only a reviewer's decision to keep one is, so it stays
-- hidden until the period ends. One row per (kind, subject id).
CREATE TABLE reviews (
    kind         TEXT        NOT NULL,
    subject_id   BIGINT      NOT NULL,
    certified_by TEXT        NOT NULL,
    certified_at TIMESTAMPTZ NOT NULL,
    until        TIMESTAMPTZ NOT NULL,
    note         TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (kind, subject_id)
);
CREATE INDEX reviews_until ON reviews (until);
