-- Phase 56: an OAuth client by the rules of MCP 2026-07-28.
--
-- On an oauth_login credential: the authorization server the login was made
-- with, by the issuer its validated metadata names (auth_issuer). Its client
-- is never presented to another server, and the `iss` an authorization
-- response carries must be it (RFC 9207). How the client was obtained
-- (registration: manual, metadata or dcr). The scopes an upstream's
-- insufficient_scope challenge named, which a step-up login asks for
-- (scope_challenge). A login pending across the upgrade has no issuer and
-- cannot complete: it is started again.
ALTER TABLE credentials ADD COLUMN auth_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN registration TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN scope_challenge TEXT NOT NULL DEFAULT '';

-- Whether the server said every authorization response names its issuer
-- (authorization_response_iss_parameter_supported): a callback without `iss`
-- is then refused. For a sign-in the issuer is the row's own.
ALTER TABLE oauth_logins ADD COLUMN iss_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE signin_states ADD COLUMN iss_required BOOLEAN NOT NULL DEFAULT FALSE;

-- PAMvMCP's own client key (private_key_jwt) is key material under custody,
-- like the chain's keys, and the keys in force are a setting: no table.
