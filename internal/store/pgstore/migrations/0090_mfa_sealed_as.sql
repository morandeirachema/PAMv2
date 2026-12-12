-- PAMv2's Phase 15: the spelling a TOTP secret was sealed under
-- (mfa_enrollments.sealed_as, store.MFASecretAAD). Migration 0083 adds it and
-- fills it before it renames a row; a database that applied 0083 before that
-- (a deployment that ran main between the 2026-12-10 audit and this fix)
-- gets the column here, empty: its second factors enrolled under capitals
-- were renamed without their spelling, and each such person enrols again,
-- or is rescued (POST /api/mfa-rescues), as deploy/UPGRADING.md says.
ALTER TABLE mfa_enrollments ADD COLUMN IF NOT EXISTS sealed_as text NOT NULL DEFAULT '';
