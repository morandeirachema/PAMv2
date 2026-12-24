-- Finding FU: the secret a target already has can be vaulted in place
-- (POST /api/credentials/{id}/secret). What it displaces is kept as a version
-- of its own reason, "set", beside a rotation's and a restore's.
ALTER TABLE credential_secret_versions DROP CONSTRAINT IF EXISTS credential_secret_versions_reason_check;
ALTER TABLE credential_secret_versions ADD CONSTRAINT credential_secret_versions_reason_check
    CHECK (reason IN ('rotate', 'restore', 'set'));
