package pgstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// CountAuditActions is the primary-trail twin of CountChainActions (Phase 24).
// Served by audit_events_actor_action_ts (migration 0011).
func (s *Store) CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE actor = $1 AND action = ANY($2) AND ts >= $3`, actor, actions, since.UTC()).Scan(&n)
	return n, err
}

var _ store.AuditCountStore = (*Store)(nil)
