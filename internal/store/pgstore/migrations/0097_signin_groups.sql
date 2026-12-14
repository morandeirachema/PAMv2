-- Fixed in v0.3.1: the groups a person's latest full sign-in asserted (a
-- directory's memberships, an OIDC or SAML groups claim), so that a personal
-- token or a registered SSH key carries them too, and a rule that denies a
-- directory group holds there. Empty for every person until they sign in.
ALTER TABLE users ADD COLUMN IF NOT EXISTS signin_groups TEXT[] NOT NULL DEFAULT '{}';
