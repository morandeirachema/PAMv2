-- Phase 67: approvals on the approver's phone. One row is one question put,
-- or waiting to be put, to one approver's authenticator about one parked
-- call, by OpenID Client-Initiated Backchannel Authentication in poll mode at
-- the issuer where the approver proved `subject`.
--
-- auth_req_enc is the provider's auth_req_id, sealed, and '' until the
-- provider acknowledged the request. next_at is when the row is next due; the
-- claim that hands it to one replica pushes it forward. expires_at is never
-- later than the parked call's own expiry.
CREATE TABLE backchannel_requests (
    id            BIGSERIAL   PRIMARY KEY,
    call_id       TEXT        NOT NULL,
    approver      TEXT        NOT NULL,
    issuer        TEXT        NOT NULL,
    subject       TEXT        NOT NULL,
    auth_req_enc  TEXT        NOT NULL DEFAULT '',
    asking        BOOLEAN     NOT NULL DEFAULT false,
    interval_secs INTEGER     NOT NULL DEFAULT 5,
    next_at       TIMESTAMPTZ NOT NULL,
    asked_at      TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (call_id, approver)
);
-- An approver's authenticator holds one question at a time: the index is
-- what decides between replicas that would each ask one.
CREATE UNIQUE INDEX backchannel_one_question ON backchannel_requests (approver) WHERE asking;
CREATE INDEX backchannel_due ON backchannel_requests (next_at);
CREATE INDEX backchannel_expiry ON backchannel_requests (expires_at);
