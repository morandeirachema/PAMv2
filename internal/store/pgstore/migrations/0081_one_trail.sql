-- PAMv2 Phase 6, step 3a: the one trail. The audit trail takes the chain
-- library's columns (who acted on whose behalf, in which scope and run) and
-- says which chain a row is in: 0, none (written before the trail was chained
-- always, without PAM_AUDIT_HMAC_KEY); 1, the server's keyed chain from before
-- this step (store.AuditMAC); 2, the one trail (internal/auditchain), which
-- every row is written into from now on. The rows of 0 and 1 stay as they
-- are: a chain cannot take another's rows without being rewritten.
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS on_behalf_of TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope        TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS session_id   TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client       TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS chain        SMALLINT NOT NULL DEFAULT 0;
UPDATE audit_events SET chain = 1 WHERE hmac IS NOT NULL AND chain = 0;
CREATE INDEX IF NOT EXISTS audit_events_chain_idx ON audit_events (chain, id);
