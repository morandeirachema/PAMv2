-- PAMv2's Phase 18: one account, many targets. A shared account is vaulted
-- once (its secret sealed under store.SharedAccountAAD, the account's id) and
-- attached to many targets: each attachment is a credential row on its target
-- with shared_account_id set and no envelope of its own, which reads and
-- writes its secret through the account. A credential sealed before keeps its
-- own envelope and AAD (store.SecretAAD), and opens as it did.
CREATE TABLE IF NOT EXISTS shared_accounts (
    id          BIGSERIAL   PRIMARY KEY,
    name        TEXT        NOT NULL UNIQUE,
    username    TEXT        NOT NULL,
    secret_type TEXT        NOT NULL DEFAULT 'password',
    secret_enc  TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at  TIMESTAMPTZ
);
ALTER TABLE credentials ADD COLUMN IF NOT EXISTS shared_account_id BIGINT REFERENCES shared_accounts (id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX IF NOT EXISTS credentials_shared_account_target_idx ON credentials (shared_account_id, target_id) WHERE shared_account_id IS NOT NULL;
-- Where the account lives: a rotation through any attachment runs there, once.
ALTER TABLE shared_accounts ADD COLUMN IF NOT EXISTS home_target_id BIGINT REFERENCES targets (id) ON DELETE SET NULL;
