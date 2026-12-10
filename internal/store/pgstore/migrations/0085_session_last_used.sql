-- PAMv2 Phase 12: a portal login's idle timeout (PAM_LOGIN_IDLE_MIN). A
-- session records when it was last used, stamped at most once a minute by the
-- resolver; NULL is a session not used since it was made.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
