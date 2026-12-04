-- Phase 52: a binding proven by signing in. A human signed on to the console
-- with their own key signs in at the identity provider their sessions come
-- from, and the subject of the ID token it answers is bound to them as
-- proven. proven_at is when they last did; NULL for an administrator's
-- statement (Phase 50).
ALTER TABLE user_subjects ADD COLUMN proven_at TIMESTAMPTZ;

-- A sign-in a human started and the provider has not sent back. The state
-- the callback presents is a bearer for that one completion, so only its
-- SHA-256 is kept, beside the SHA-256 of the cookie set on the browser that
-- started it, which the callback must present as well. used_at is set by the
-- one conditional UPDATE that wins. A deleted human's sign-ins go with them.
CREATE TABLE signin_states (
    state_hash   TEXT        PRIMARY KEY,
    browser_hash TEXT        NOT NULL,
    user_id      BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer       TEXT        NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX signin_states_expires ON signin_states (expires_at);
