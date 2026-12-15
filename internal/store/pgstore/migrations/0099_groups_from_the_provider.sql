-- PAMv2's Phase 23: groups from the provider. A SCIM key made for it manages
-- groups over /scim/v2/Groups as well as the roster (manage_groups; false for
-- every key from before, which reaches what it reached). A group it manages
-- is a row here: the SCIM resource, with the id and the names the provider
-- knows it by. name is display_name in the one spelling of Phase 16
-- (auth.CanonicalGroup) and never changes, because it is what a grant names.
-- Who is in a group stays where every door already reads it, users.groups:
-- that column is not changed here, and a row from before reads as it did.
ALTER TABLE scim_keys ADD COLUMN IF NOT EXISTS manage_groups BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS scim_groups (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    external_id  TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS scim_groups_external_id_key ON scim_groups (external_id) WHERE external_id <> '';

-- Members of a group are found by it.
CREATE INDEX IF NOT EXISTS users_groups_idx ON users USING GIN (groups);
