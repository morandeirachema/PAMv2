package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// AddMySQLAccount records an account about to be made (PAMv2's Phase 34).
func (s *PGStore) AddMySQLAccount(ctx context.Context, a *store.MySQLAccount) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO mysql_accounts (target_id, target, credential_id, account, host, template, addr, tls, holder, actor)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id, created_at, seen_at`,
		a.TargetID, a.Target, a.CredentialID, a.Account, a.Host, a.Template, a.Addr, a.TLS, a.Holder, a.Actor).Scan(&a.ID, &a.CreatedAt, &a.SeenAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	a.Attempts, a.LastError, a.TriedAt = 0, "", nil
	return err
}

// TouchMySQLAccount sets a row's last beat.
func (s *PGStore) TouchMySQLAccount(ctx context.Context, id int64, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE mysql_accounts SET seen_at = $2 WHERE id = $1`, id, at.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ListMySQLAccounts returns every row, by id.
func (s *PGStore) ListMySQLAccounts(ctx context.Context) ([]store.MySQLAccount, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, target_id, target, credential_id, account, host, template, addr, tls, holder, actor,
		created_at, seen_at, attempts, last_error, tried_at FROM mysql_accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.MySQLAccount, error) {
		var a store.MySQLAccount
		err := row.Scan(&a.ID, &a.TargetID, &a.Target, &a.CredentialID, &a.Account, &a.Host, &a.Template, &a.Addr, &a.TLS, &a.Holder, &a.Actor,
			&a.CreatedAt, &a.SeenAt, &a.Attempts, &a.LastError, &a.TriedAt)
		return a, err
	})
}

// NoteMySQLAccountFailed counts a drop that failed.
func (s *PGStore) NoteMySQLAccountFailed(ctx context.Context, id int64, at time.Time, reason string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE mysql_accounts SET attempts = attempts + 1, last_error = $2, tried_at = $3 WHERE id = $1`,
		id, reason, at.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteMySQLAccount forgets an account that is gone.
func (s *PGStore) DeleteMySQLAccount(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM mysql_accounts WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}
