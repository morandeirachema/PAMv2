-- PAMv2's Phase 3, step 3: the agent broker's key material moves into the
-- table the server keeps in the default schema, public.key_material, which the
-- server's migrations create and the agent broker applies before its own. Both
-- programs seal key material under the AAD keymaterial:<name>, so with one KEK
-- each opens the other's rows, and both programs' rotations cover the table.
-- The names do not collide: the server's are ssh_*, live_bus_key and broker_*,
-- the agent broker's audit_hmac_key, audit_sign_seed and oauth_client_key. A
-- name both hold stops the move, and nothing moves.
DO $$
DECLARE clash TEXT;
BEGIN
  SELECT k.name INTO clash FROM key_material k JOIN public.key_material p USING (name) LIMIT 1;
  IF clash IS NOT NULL THEN
    RAISE EXCEPTION 'key material % is held by both the server and the agent broker; nothing was moved', clash;
  END IF;
END $$;

INSERT INTO public.key_material (name, value) SELECT name, value FROM key_material;

DROP TABLE key_material;
