-- PAMv2's Phase 16: groups as grant subjects. A grant, a safe membership and
-- a label or restriction rule may name a group of people (subject_type
-- 'group'); a person's groups are those on their row and those their sign-in
-- asserted, which a session keeps (sessions.groups), each in one spelling:
-- lower-case without surrounding spaces (auth.CanonicalGroup), as Phase 9
-- gave people one name. The approver groups already on rows take it here.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS groups TEXT[] NOT NULL DEFAULT '{}';

UPDATE users SET groups = ARRAY(
    SELECT DISTINCT lower(btrim(g)) FROM unnest(groups) AS g WHERE btrim(g) <> '' ORDER BY 1)
 WHERE groups <> ARRAY(SELECT DISTINCT lower(btrim(g)) FROM unnest(groups) AS g WHERE btrim(g) <> '' ORDER BY 1);

ALTER TABLE label_rules DROP CONSTRAINT IF EXISTS label_rules_subject_type_check;
ALTER TABLE label_rules ADD CONSTRAINT label_rules_subject_type_check CHECK (subject_type IN ('user', 'role', 'group'));
ALTER TABLE restriction_rules DROP CONSTRAINT IF EXISTS restriction_rules_subject_type_check;
ALTER TABLE restriction_rules ADD CONSTRAINT restriction_rules_subject_type_check CHECK (subject_type IN ('user', 'role', 'group'));
