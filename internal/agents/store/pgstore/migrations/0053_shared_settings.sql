-- PAMv2's Phase 3, step 4: the agent broker's settings move into the table the
-- server keeps in the default schema, public.settings. Its rows are runtime
-- state (the kill switch, idle and risk stamps, the OAuth client keys' list,
-- the usage clock): never secret, and their keys never start with PAM_, as
-- every key the server keeps as configuration does. The server reads only the
-- keys it knows as configuration and exports nothing else. A key both programs
-- hold stops the move, and nothing moves.
DO $$
DECLARE clash TEXT;
BEGIN
  SELECT s.key INTO clash FROM settings s JOIN public.settings p USING (key) LIMIT 1;
  IF clash IS NOT NULL THEN
    RAISE EXCEPTION 'setting % is held by both the server and the agent broker; nothing was moved', clash;
  END IF;
END $$;

INSERT INTO public.settings (key, value, updated_at) SELECT key, value, updated_at FROM settings;

DROP TABLE settings;
