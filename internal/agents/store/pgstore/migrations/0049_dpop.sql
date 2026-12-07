-- Phase 65: credentials that are not bearers. An agent bound with
-- dpop_required presents a proof of possession (RFC 9449) with every request.
-- A key agent's proof must be by the key whose thumbprint is dpop_jkt; a
-- token-bearing agent's by the key its token names (cnf.jkt), so the column
-- stays '' for it.
ALTER TABLE agent_keys
    ADD COLUMN dpop_required BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN dpop_jkt      TEXT    NOT NULL DEFAULT '';

-- A call parked by a request that proved possession is judged as proven when
-- it is decided: policy is asked again then, and the request is long gone.
ALTER TABLE parked_calls ADD COLUMN proven BOOLEAN NOT NULL DEFAULT false;

-- A proof is used once. Its identifier is kept, per key, until the proof is
-- too old to be accepted anyway; the primary key decides between replicas
-- that see the same proof at once.
CREATE TABLE dpop_proofs (
    jkt        TEXT        NOT NULL,
    jti        TEXT        NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (jkt, jti)
);
CREATE INDEX dpop_proofs_expiry ON dpop_proofs (expires_at);
