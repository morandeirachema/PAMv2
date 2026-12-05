-- Which single-sign-on subject holds which name (2026-12 review, finding DF).
-- An OIDC user is named by `preferred_username`, which OpenID Connect does not
-- promise is unique; only (iss, sub) identifies a person. The name is still
-- the identity everywhere else (grants, four-eyes, the actor of the audit
-- trail), so the first subject to sign in under a name holds it and another
-- subject presenting it is refused. No existing row is changed and nobody is
-- renamed: the table starts empty and fills as people sign in.
CREATE TABLE IF NOT EXISTS sso_subjects (
    id         BIGSERIAL   PRIMARY KEY,
    username   TEXT        NOT NULL,
    source     TEXT        NOT NULL,
    issuer     TEXT        NOT NULL,
    subject    TEXT        NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One holder per name, ignoring case. BindSSOSubject's ON CONFLICT names this
-- index by its expression, so the two must stay the same.
CREATE UNIQUE INDEX IF NOT EXISTS sso_subjects_username_lower_idx ON sso_subjects (lower(username));
