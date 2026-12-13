-- PAMv2's Phase 19: a sign-in by client certificate binds its session to the
-- certificate's SHA-256, which every use of the session must present again.
-- '' for every session made otherwise, as every session made before is.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS cert_sha256 TEXT NOT NULL DEFAULT '';
