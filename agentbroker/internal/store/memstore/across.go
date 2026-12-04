package memstore

import (
	"context"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- policy across calls (Phase 64) ---

type budgetKey struct {
	key   string
	start int64
}

func (m *Memstore) FindChain(_ context.Context, q store.ChainQuery) ([]store.ChainEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ChainEvent{}
rows:
	for i := len(m.chain) - 1; i >= 0 && len(out) < limit; i-- {
		ev := m.chain[i]
		switch {
		case ev.Action != q.Action, q.Actor != "" && ev.Actor != q.Actor, q.SessionID != "" && ev.SessionID != q.SessionID,
			ev.TS.Before(q.Since), !q.Before.IsZero() && !ev.TS.Before(q.Before):
			continue
		}
		for _, part := range q.Contains {
			if !strings.Contains(ev.Detail, part) {
				continue rows
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

func (m *Memstore) SpendBudget(_ context.Context, key string, windowStart time.Time, limit int) (int, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := budgetKey{key, windowStart.UTC().UnixNano()}
	used := m.budgets[k]
	if used >= limit {
		return used, false, nil
	}
	m.budgets[k] = used + 1
	return used + 1, true, nil
}

func (m *Memstore) SweepBudgets(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k := range m.budgets {
		if k.start < before.UTC().UnixNano() {
			delete(m.budgets, k)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) TaintRun(_ context.Context, t *store.RunTaint) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.taints[t.RunID]; ok {
		return false, nil
	}
	t.TaintedAt = time.Now().UTC()
	m.taints[t.RunID] = *t
	return true, nil
}

func (m *Memstore) GetRunTaint(_ context.Context, runID string) (*store.RunTaint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.taints[runID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &t, nil
}

func (m *Memstore) SweepRunTaints(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, t := range m.taints {
		if t.TaintedAt.Before(before) {
			delete(m.taints, id)
			n++
		}
	}
	return n, nil
}
