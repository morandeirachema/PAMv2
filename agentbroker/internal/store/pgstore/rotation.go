package pgstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- credential rotation (Phase 36) ---

// RotateCredentialSecret is one conditional UPDATE: the new envelope lands only
// on the row that still holds the envelope the rotation opened.
func (s *Store) RotateCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE credentials SET secret_enc = $3, rotated_at = $4 WHERE id = $1 AND secret_enc = $2`, id, oldEnc, newEnc, at.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1 FROM credentials WHERE id = $1`, id).Scan(&one); err != nil {
		return mapErr(err) // gone: ErrNotFound
	}
	return store.ErrConflict
}
