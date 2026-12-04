package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- policy across calls (Phase 64) ---

// FindChain narrows by the indexed columns and by substrings of the detail
// (strpos, so nothing in a fragment is a pattern), newest first.
func (s *Store) FindChain(ctx context.Context, q store.ChainQuery) ([]store.ChainEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	where, args := `action = $1 AND ts >= $2`, []any{q.Action, q.Since.UTC()}
	add := func(clause string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(clause, len(args))
	}
	if q.Actor != "" {
		add(` AND actor = $%d`, q.Actor)
	}
	if q.SessionID != "" {
		add(` AND session_id = $%d`, q.SessionID)
	}
	if !q.Before.IsZero() {
		add(` AND ts < $%d`, q.Before.UTC())
	}
	for _, part := range q.Contains {
		add(` AND strpos(detail, $%d) > 0`, part)
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `SELECT `+chainCols+` FROM chain_events WHERE `+where+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.ChainEvent, error) { return scanChain(r) })
	if out == nil {
		out = []store.ChainEvent{}
	}
	return out, err
}

// SpendBudget is one statement: the insert takes the first use of a window,
// and the update on conflict takes a later one only while the count is under
// the limit. No row back means the limit was reached.
func (s *Store) SpendBudget(ctx context.Context, key string, windowStart time.Time, limit int) (int, bool, error) {
	if limit < 1 {
		return 0, false, nil
	}
	var used int
	err := s.pool.QueryRow(ctx, `INSERT INTO rule_budgets (key, window_start, used) VALUES ($1, $2, 1)
		ON CONFLICT (key, window_start) DO UPDATE SET used = rule_budgets.used + 1 WHERE rule_budgets.used < $3
		RETURNING used`, key, windowStart.UTC(), limit).Scan(&used)
	if err == nil {
		return used, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT used FROM rule_budgets WHERE key = $1 AND window_start = $2`, key, windowStart.UTC()).Scan(&used); err != nil {
		return 0, false, err
	}
	return used, false, nil
}

func (s *Store) SweepBudgets(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM rule_budgets WHERE window_start < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) TaintRun(ctx context.Context, t *store.RunTaint) (bool, error) {
	err := s.pool.QueryRow(ctx, `INSERT INTO tainted_runs (run_id, agent, tool, call_id) VALUES ($1,$2,$3,$4)
		ON CONFLICT (run_id) DO NOTHING RETURNING tainted_at`, t.RunID, t.Agent, t.Tool, t.CallID).Scan(&t.TaintedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) GetRunTaint(ctx context.Context, runID string) (*store.RunTaint, error) {
	var t store.RunTaint
	if err := s.pool.QueryRow(ctx, `SELECT run_id, agent, tool, call_id, tainted_at FROM tainted_runs WHERE run_id = $1`, runID).
		Scan(&t.RunID, &t.Agent, &t.Tool, &t.CallID, &t.TaintedAt); err != nil {
		return nil, mapErr(err)
	}
	return &t, nil
}

func (s *Store) SweepRunTaints(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM tainted_runs WHERE tainted_at < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
