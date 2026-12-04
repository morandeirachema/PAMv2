-- Phase 10: PostgreSQL targets carry the database name the db_query tool
-- connects to; ssh and mcp targets leave it empty.
ALTER TABLE targets ADD COLUMN database TEXT NOT NULL DEFAULT '';
