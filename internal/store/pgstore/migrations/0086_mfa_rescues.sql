-- PAMv2 Phase 12: administrator-assisted second-factor recovery. An
-- administrator issues a single-use rescue code for a person who lost their
-- second factor; with PAM_MFA_RESCUE_FOUR_EYES another administrator approves
-- it, and only then is the code made (code_hash stays empty until approval).
-- Used once, within its hour, at sign-in in place of the factor; only the
-- code's SHA-256 is kept.
CREATE TABLE IF NOT EXISTS mfa_rescues (
    id           BIGSERIAL   PRIMARY KEY,
    username     TEXT        NOT NULL REFERENCES users (username) ON DELETE CASCADE ON UPDATE CASCADE,
    code_hash    TEXT        NOT NULL DEFAULT '',
    requested_by TEXT        NOT NULL,
    approved_by  TEXT        NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS mfa_rescues_code_idx ON mfa_rescues (code_hash) WHERE code_hash <> '';
