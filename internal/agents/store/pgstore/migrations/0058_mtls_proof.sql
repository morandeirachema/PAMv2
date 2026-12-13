-- PAMv2's Phase 19: an agent's X.509-SVID at the agents' door is a proof too,
-- by the TLS handshake (proof:mtls). A parked call keeps how it was proven, so
-- the rows of its decision and its execution say it; '' reads as dpop, as
-- every call parked before was.
ALTER TABLE parked_calls ADD COLUMN IF NOT EXISTS proof TEXT NOT NULL DEFAULT '';
