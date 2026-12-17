-- PAMv2's Phase 30: web sessions to self-hosted consoles. How a web target's
-- vaulted login is made: basic, header:<name> or form:<path>:<user>:<password>.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS web_login TEXT NOT NULL DEFAULT '';
