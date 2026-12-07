-- Phase 38: approval channels. One row per decision link minted for one human
-- and one parked call. The link is a bearer (whoever holds it decides as that
-- human, once), so only its SHA-256 is kept, like resume tokens; used_at is set
-- by the one conditional UPDATE that wins the spend. expires_at is never later
-- than the parked call's own expiry; the minute sweep deletes what is past it.
CREATE TABLE approval_links (
    jti         TEXT        PRIMARY KEY,
    call_id     TEXT        NOT NULL,
    approver    TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX approval_links_call ON approval_links (call_id);
CREATE INDEX approval_links_expires ON approval_links (expires_at);
