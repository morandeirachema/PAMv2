package pgstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- retained call results (Phase 32) ---

// PutCallResult is a plain insert: the primary key makes a second row for the
// same call a unique violation, which mapErr turns into ErrConflict.
func (s *Store) PutCallResult(ctx context.Context, r *store.CallResult) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO call_results (call_id, session_id, agent, tool, result_sha256, result_bytes, sealed, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at`,
		r.CallID, r.SessionID, r.Agent, r.Tool, r.SHA256, r.Bytes, r.Sealed, r.ExpiresAt.UTC()).Scan(&r.CreatedAt))
}

func (s *Store) GetCallResult(ctx context.Context, callID string) (*store.CallResult, error) {
	var r store.CallResult
	err := s.pool.QueryRow(ctx, `SELECT call_id, session_id, agent, tool, result_sha256, result_bytes, sealed, created_at, expires_at FROM call_results WHERE call_id = $1`, callID).
		Scan(&r.CallID, &r.SessionID, &r.Agent, &r.Tool, &r.SHA256, &r.Bytes, &r.Sealed, &r.CreatedAt, &r.ExpiresAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &r, nil
}

// SweepCallResults is one DELETE: a row is claimed by exactly one sweeper.
func (s *Store) SweepCallResults(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM call_results WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
