package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- grant lifecycle (Phase 23) ---

const grantCols = "id, target_id, agent, created_at, expires_at, granted_by, justification, namespaces, last_used_at"

func scanGrant(r pgx.CollectableRow) (store.TargetGrant, error) {
	var g store.TargetGrant
	err := r.Scan(&g.ID, &g.TargetID, &g.Agent, &g.CreatedAt, &g.ExpiresAt, &g.GrantedBy, &g.Justification, &g.Namespaces, &g.LastUsedAt)
	g.Namespaces = allowOrNil(g.Namespaces)
	return g, err
}

func (s *Store) TouchGrant(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE target_grants SET last_used_at = $2 WHERE id = $1`, id, at.UTC()))
}

// SweepExpiredGrants deletes in one statement and returns what went, so two
// replicas sweeping at once cannot both claim the same row.
func (s *Store) SweepExpiredGrants(ctx context.Context, now time.Time) ([]store.TargetGrant, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM target_grants WHERE expires_at IS NOT NULL AND expires_at <= $1 RETURNING `+grantCols, now.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanGrant)
}

func (s *Store) DeleteGrantFor(ctx context.Context, targetID int64, agent string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM target_grants WHERE target_id = $1 AND agent = $2`, targetID, agent))
}
