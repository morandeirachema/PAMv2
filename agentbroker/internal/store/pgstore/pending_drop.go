package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- pending drops (Phase 60) ---

func (s *Store) AddPendingDrop(ctx context.Context, d *store.PendingDrop) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO pending_drops (target_id, credential_id, login, call_id) VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		d.TargetID, d.CredentialID, d.Login, d.CallID).Scan(&d.ID, &d.CreatedAt))
}

func (s *Store) ListPendingDrops(ctx context.Context) ([]store.PendingDrop, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, target_id, credential_id, login, call_id, created_at, attempts, last_error, last_try_at FROM pending_drops ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.PendingDrop, error) {
		var d store.PendingDrop
		err := r.Scan(&d.ID, &d.TargetID, &d.CredentialID, &d.Login, &d.CallID, &d.CreatedAt, &d.Attempts, &d.LastError, &d.LastTryAt)
		return d, err
	})
	if out == nil {
		out = []store.PendingDrop{}
	}
	return out, err
}

func (s *Store) ClaimPendingDrop(ctx context.Context, id int64, now, staleBefore time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE pending_drops SET attempts = attempts + 1, last_try_at = $2 WHERE id = $1 AND (last_try_at IS NULL OR last_try_at < $3)`,
		id, now.UTC(), staleBefore.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1 FROM pending_drops WHERE id = $1`, id).Scan(&one); err != nil {
		return mapErr(err)
	}
	return store.ErrConflict
}

func (s *Store) NotePendingDropFailed(ctx context.Context, id int64, reason string) error {
	return affected(s.pool.Exec(ctx, `UPDATE pending_drops SET last_error = $2 WHERE id = $1`, id, reason))
}

func (s *Store) DeletePendingDrop(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM pending_drops WHERE id = $1`, id))
}
