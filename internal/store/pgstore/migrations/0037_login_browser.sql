-- Phase 53: a login only its human can complete. Phase 48's consent URL was a
-- bearer: whoever opened it connected their own upstream account. A login now
-- keeps the SHA-256 of a cookie set on the browser that started it, and the
-- callback completes it only in that browser. A login started before this
-- migration keeps '' and cannot complete; it is started again.
ALTER TABLE oauth_logins ADD COLUMN browser_hash TEXT NOT NULL DEFAULT '';
