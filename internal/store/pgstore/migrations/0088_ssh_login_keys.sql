-- PAMv2 Phase 12: SSH public-key and FIDO2 (sk-) login to the proxy
-- (PAM_PROXY_PUBLICKEY_LOGIN). A person registers their own public keys; a
-- key's owner is a users row, and the fingerprint (SHA256, as OpenSSH prints
-- it) is unique across everyone's keys.
CREATE TABLE IF NOT EXISTS ssh_login_keys (
    id          BIGSERIAL   PRIMARY KEY,
    username    TEXT        NOT NULL REFERENCES users (username) ON DELETE CASCADE ON UPDATE CASCADE,
    name        TEXT        NOT NULL,
    fingerprint TEXT        NOT NULL UNIQUE,
    public_key  TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (username, name)
);
