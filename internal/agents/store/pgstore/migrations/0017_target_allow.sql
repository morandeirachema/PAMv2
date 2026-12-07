-- Phase 33: an http target carries the only requests the http_call tool may
-- make to it, one "METHOD /path/pattern" per element. Other kinds leave it
-- empty; the API refuses an http target without at least one entry.
ALTER TABLE targets ADD COLUMN allow TEXT[] NOT NULL DEFAULT '{}';
