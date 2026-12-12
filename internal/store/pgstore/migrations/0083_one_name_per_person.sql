-- PAMv2 Phase 9, finding CX: one name per person. Every row that names a
-- person is renamed into the one spelling every sign-in source names its
-- principal with (auth.CanonicalName: lower-case, no surrounding spaces), so
-- a person who signs in through a directory and through single sign-on is
-- one person with one second factor and one set of grants.
--
-- Two rows that would become one are not merged silently: while
-- pam_name_clashes() (0082) lists any, this migration refuses, and the
-- server does not start, until the operator chooses with
-- `pam-server -one-name -keep <spelling>` (deploy/UPGRADING.md, Phase 9).
--
-- What records who did something is history and keeps the name it was
-- written with: the audit trail's actors, a request's requester and
-- approver, a certificate's or a review's author.
DO $$
DECLARE
    clashes text;
BEGIN
    SELECT string_agg(tbl || CASE WHEN scope = '' THEN '' ELSE ' (' || scope || ')' END
                      || ': ' || array_to_string(names, ', '), '; ')
      INTO clashes FROM pam_name_clashes();
    IF clashes IS NOT NULL THEN
        RAISE EXCEPTION 'one name per person (PAMv2 Phase 9): these rows would become one and are not merged silently: %. Choose the spelling to keep with: pam-server -one-name -keep <spelling> (deploy/UPGRADING.md)', clashes;
    END IF;
END $$;

-- Sign-in challenges live minutes: one in another spelling is dropped.
DELETE FROM mfa_webauthn_challenges WHERE username <> lower(btrim(username));

UPDATE users            SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE sessions         SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
-- A TOTP secret is sealed under its owner's name (store.MFAAAD), and SQL
-- cannot open the vault to seal it again: the row keeps the spelling it was
-- sealed under, which the server reads it with (store.MFASecretAAD) until the
-- next enrolment or KEK rotation seals it under the one name. Without it every
-- second factor enrolled under capitals stopped opening (found on a real
-- upgrade from v0.1.1, PAMv2's Phase 15).
ALTER TABLE mfa_enrollments ADD COLUMN IF NOT EXISTS sealed_as text NOT NULL DEFAULT '';
UPDATE mfa_enrollments  SET sealed_as = username WHERE username <> lower(btrim(username)) AND sealed_as = '';
UPDATE mfa_enrollments  SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE mfa_recovery_codes SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE webauthn_credentials SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE vendors          SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE sso_subjects     SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));
UPDATE recording_collection_members SET username = lower(btrim(username)) WHERE username <> lower(btrim(username));

UPDATE target_grants     SET subject = lower(btrim(subject)) WHERE subject_type = 'user' AND subject <> lower(btrim(subject));
UPDATE safe_members      SET subject = lower(btrim(subject)) WHERE subject_type = 'user' AND subject <> lower(btrim(subject));
UPDATE label_rules       SET subject = lower(btrim(subject)) WHERE subject_type = 'user' AND subject <> lower(btrim(subject));
UPDATE restriction_rules SET subject = lower(btrim(subject)) WHERE subject_type = 'user' AND subject <> lower(btrim(subject));
UPDATE campaign_items    SET subject = lower(btrim(subject)) WHERE subject_type = 'user' AND subject <> lower(btrim(subject));

-- An agent's owner is a person. The table is this server's own broker's, which
-- the agent broker's migration 0055 moved into its schema and dropped (PAMv2's
-- Phase 5): where pam-server has run the agent broker it is gone, and the agent
-- broker's 0057 renames the owners there. Unconditional, this statement kept
-- every such deployment from starting (found by the audit of 2026-12-10).
DO $$
BEGIN
    IF to_regclass('agent_keys') IS NOT NULL THEN
        UPDATE agent_keys SET owner = lower(btrim(owner)) WHERE owner <> lower(btrim(owner));
    END IF;
END $$;
