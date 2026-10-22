package pgstore

import (
	"context"

	"github.com/morandeirachema/pamvmcp/internal/store"
)

// --- workload identity bindings (Phase 26) ---

func (s *Store) GetAgentKeyByBinding(ctx context.Context, issuer, subject string) (*store.AgentKey, error) {
	if issuer == "" || subject == "" {
		return nil, store.ErrNotFound
	}
	return scanKey(s.pool.QueryRow(ctx, `SELECT `+keyCols+` FROM agent_keys WHERE issuer = $1 AND subject = $2 AND retired_at IS NULL`, issuer, subject))
}
