package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- activity (Phase 59) ---

func (s *Store) ListChainBetween(ctx context.Context, since, until time.Time, afterID int64, limit int) ([]store.ChainEvent, error) {
	return s.queryChain(ctx, "ts >= $1 AND ts < $2 AND id > $3", limit, since.UTC(), until.UTC(), afterID)
}

func (s *Store) NoteUse(ctx context.Context, agent, tool, target string, at time.Time) (bool, error) {
	var first bool
	err := s.pool.QueryRow(ctx, `INSERT INTO agent_usage (agent, tool, target, first_at, last_at) VALUES ($1,$2,$3,$4,$4)
ON CONFLICT (agent, tool, target) DO UPDATE SET last_at = GREATEST(agent_usage.last_at, EXCLUDED.last_at), calls = agent_usage.calls + 1
RETURNING (xmax = 0)`, agent, tool, target, at.UTC()).Scan(&first)
	return first, err
}

func (s *Store) ListUsage(ctx context.Context, agent string) ([]store.Usage, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent, tool, target, first_at, last_at, calls FROM agent_usage WHERE agent = $1 ORDER BY tool, target`, agent)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Usage, error) {
		var u store.Usage
		err := r.Scan(&u.Agent, &u.Tool, &u.Target, &u.FirstAt, &u.LastAt, &u.Calls)
		return u, err
	})
	if out == nil {
		out = []store.Usage{}
	}
	return out, err
}
