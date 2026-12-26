package pgstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// Shared accounts (PAMv2's Phase 18, migration 0095).

// CreateSharedAccount inserts an account with no secret yet.
func (s *PGStore) CreateSharedAccount(ctx context.Context, a *store.SharedAccount) error {
	if a.SecretType == "" {
		a.SecretType = store.SecretTypePassword
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO shared_accounts (name, username, secret_type, home_target_id) VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
		a.Name, a.Username, a.SecretType, a.HomeTargetID).Scan(&a.ID, &a.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case "23503":
		return store.ErrNotFound
	}
	return err
}

// SetSharedAccountSecret sets an account's envelope.
func (s *PGStore) SetSharedAccountSecret(ctx context.Context, id int64, secretEnc string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE shared_accounts SET secret_enc = $1 WHERE id = $2`, secretEnc, id)
}

// GetSharedAccount returns an account with its envelope.
func (s *PGStore) GetSharedAccount(ctx context.Context, id int64) (*store.SharedAccount, error) {
	var a store.SharedAccount
	err := s.pool.QueryRow(ctx, `SELECT a.id, a.name, a.username, a.secret_type, a.secret_enc, a.home_target_id, a.created_at, a.rotated_at, a.restored_at,
		(SELECT count(*) FROM credentials c WHERE c.shared_account_id = a.id) FROM shared_accounts a WHERE a.id = $1`, id).
		Scan(&a.ID, &a.Name, &a.Username, &a.SecretType, &a.SecretEnc, &a.HomeTargetID, &a.CreatedAt, &a.RotatedAt, &a.RestoredAt, &a.Attached)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListSharedAccounts returns every account without its envelope.
func (s *PGStore) ListSharedAccounts(ctx context.Context) ([]store.SharedAccount, error) {
	rows, err := s.pool.Query(ctx, `SELECT a.id, a.name, a.username, a.secret_type, a.home_target_id, a.created_at, a.rotated_at, a.restored_at,
		(SELECT count(*) FROM credentials c WHERE c.shared_account_id = a.id) FROM shared_accounts a ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.SharedAccount, error) {
		var a store.SharedAccount
		err := r.Scan(&a.ID, &a.Name, &a.Username, &a.SecretType, &a.HomeTargetID, &a.CreatedAt, &a.RotatedAt, &a.RestoredAt, &a.Attached)
		return a, err
	})
}

// DeleteSharedAccount removes an account no target holds. With
// store.KeepDeleted it is kept (PAMv2's Phase 37).
func (s *PGStore) DeleteSharedAccount(ctx context.Context, id int64) error {
	k := store.KeepOf(ctx)
	var it *store.DeletedItem
	err := s.inTx(ctx, func(tx pgx.Tx) (err error) {
		if k != nil {
			if it, err = keepSharedAccount(ctx, tx, k, id); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM shared_accounts WHERE id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		return err
	})
	if c := pgCode(err); c == "23503" || c == "23001" { // a target holds it (ON DELETE RESTRICT)
		return store.ErrConflict
	}
	if err == nil && k != nil {
		k.Item = it
	}
	return err
}

// AttachSharedAccount attaches an account to a target as a credential there.
func (s *PGStore) AttachSharedAccount(ctx context.Context, accountID, targetID int64) (*store.Credential, error) {
	a, err := s.GetSharedAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	c := store.Credential{TargetID: targetID, Username: a.Username, SecretType: a.SecretType, SharedAccountID: &a.ID}
	err = s.pool.QueryRow(ctx, `INSERT INTO credentials (target_id, username, secret_type, secret_enc, shared_account_id)
		VALUES ($1, $2, $3, '', $4) RETURNING id, created_at`, targetID, a.Username, a.SecretType, a.ID).Scan(&c.ID, &c.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return nil, store.ErrConflict
	case "23503":
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.SecretEnc = a.SecretEnc
	return &c, nil
}

// AdoptCredential makes an existing credential an attachment of an account.
func (s *PGStore) AdoptCredential(ctx context.Context, accountID, credentialID int64) error {
	if _, err := s.GetSharedAccount(ctx, accountID); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE credentials SET shared_account_id = $1, secret_enc = '',
		double_lock_holder = '', double_lock_verifier = '', double_lock_enc = ''
		WHERE id = $2 AND shared_account_id IS NULL`, accountID, credentialID)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.sharedAccountOf(ctx, credentialID); err != nil {
			return err
		}
		return store.ErrConflict
	}
	return nil
}
