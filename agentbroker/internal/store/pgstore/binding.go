package pgstore

import (
	"context"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- workload identity bindings (Phase 26) ---

func (s *Store) GetAgentKeyByBinding(ctx context.Context, issuer, actorIssuer, subject string) (*store.AgentKey, error) {
	if issuer == "" || subject == "" {
		return nil, store.ErrNotFound
	}
	return scanKey(s.pool.QueryRow(ctx, `SELECT `+keyCols+` FROM agent_keys WHERE issuer = $1 AND actor_issuer = $2 AND subject = $3 AND retired_at IS NULL`, issuer, actorIssuer, subject))
}
