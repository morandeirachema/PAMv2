package pgstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- approval decision links (Phase 38) ---

func (s *Store) CreateApprovalLink(ctx context.Context, l *store.ApprovalLink) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO approval_links (jti, call_id, approver, expires_at) VALUES ($1,$2,$3,$4) RETURNING created_at`,
		l.JTI, l.CallID, l.Approver, l.ExpiresAt.UTC()).Scan(&l.CreatedAt))
}

// PeekApprovalLink is the one definition of a spendable link: known,
// unexpired, unused. Anything else is ErrNotFound, whatever the reason.
func (s *Store) PeekApprovalLink(ctx context.Context, jti string, now time.Time) (*store.ApprovalLink, error) {
	var l store.ApprovalLink
	err := s.pool.QueryRow(ctx, `SELECT jti, call_id, approver, expires_at, used_at, created_at FROM approval_links
		WHERE jti = $1 AND expires_at > $2 AND used_at IS NULL`, jti, now.UTC()).
		Scan(&l.JTI, &l.CallID, &l.Approver, &l.ExpiresAt, &l.UsedAt, &l.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &l, nil
}

// ConsumeApprovalLink is one conditional UPDATE: exactly one caller, on any
// replica, sees the row come back.
func (s *Store) ConsumeApprovalLink(ctx context.Context, jti string, now time.Time) (*store.ApprovalLink, error) {
	var l store.ApprovalLink
	err := s.pool.QueryRow(ctx, `UPDATE approval_links SET used_at = $2 WHERE jti = $1 AND expires_at > $2 AND used_at IS NULL
		RETURNING jti, call_id, approver, expires_at, used_at, created_at`, jti, now.UTC()).
		Scan(&l.JTI, &l.CallID, &l.Approver, &l.ExpiresAt, &l.UsedAt, &l.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return &l, nil
}

func (s *Store) DeleteApprovalLinks(ctx context.Context, callID string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM approval_links WHERE call_id = $1`, callID)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// SweepApprovalLinks is one DELETE: a row is claimed by exactly one sweeper.
func (s *Store) SweepApprovalLinks(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM approval_links WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
