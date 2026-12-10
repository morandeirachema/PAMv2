-- PAMv2 Phase 9, finding CX: one name per person. A person's name is kept in
-- one spelling, auth.CanonicalName: lower-case, without surrounding spaces.
-- 0083 renames every row that names a person into it; two rows that would
-- then be one (one person, one grant, one second factor) are not merged
-- silently. pam_name_clashes() lists them, for 0083's refusal and for
-- `pam-server -one-name`, which lets the operator choose the spelling whose
-- rows survive; it lives in its own migration so that it is there for the
-- tool while 0083 refuses.
CREATE OR REPLACE FUNCTION pam_name_clashes()
RETURNS TABLE (tbl text, scope text, canon text, names text[])
LANGUAGE sql STABLE AS $$
    SELECT 'users', '', lower(btrim(username)), array_agg(username ORDER BY id)
      FROM users GROUP BY 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'mfa_enrollments', '', lower(btrim(username)), array_agg(username ORDER BY username)
      FROM mfa_enrollments GROUP BY 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'vendors', '', lower(btrim(username)), array_agg(username ORDER BY id)
      FROM vendors GROUP BY 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'sso_subjects', '', lower(btrim(username)), array_agg(username ORDER BY id)
      FROM sso_subjects GROUP BY 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'target_grants', 'target:' || target_id || ' credential:' || COALESCE(credential_id, 0),
           lower(btrim(subject)), array_agg(subject ORDER BY id)
      FROM target_grants WHERE subject_type = 'user'
     GROUP BY target_id, COALESCE(credential_id, 0), 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'safe_members', 'safe:' || safe_id, lower(btrim(subject)), array_agg(subject ORDER BY id)
      FROM safe_members WHERE subject_type = 'user'
     GROUP BY safe_id, 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'label_rules', 'selector:' || selector || ' effect:' || effect, lower(btrim(subject)), array_agg(subject ORDER BY id)
      FROM label_rules WHERE subject_type = 'user'
     GROUP BY selector, effect, 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'recording_collection_members', 'collection:' || collection_id, lower(btrim(username)), array_agg(username ORDER BY username)
      FROM recording_collection_members
     GROUP BY collection_id, 3 HAVING count(*) > 1
    UNION ALL
    SELECT 'mfa_recovery_codes', 'code', lower(btrim(username)), array_agg(username ORDER BY username)
      FROM mfa_recovery_codes
     GROUP BY code_hash, 3 HAVING count(*) > 1
$$;
