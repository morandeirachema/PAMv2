-- PAMv2's Phase 17: retention the chain allows. A cut deletes the one trail's
-- rows through through_id, after archiving them, and keeps here the HMAC of
-- the last one: GET /api/audit/verify verifies from it, and the trail's
-- audit.trail_cut row names it, so it is believed only when a verified row
-- says so. One row, the latest cut's.
CREATE TABLE IF NOT EXISTS audit_anchor (
    one        BOOLEAN     PRIMARY KEY DEFAULT true CHECK (one),
    through_id BIGINT      NOT NULL,
    head       BYTEA       NOT NULL,
    cut_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
