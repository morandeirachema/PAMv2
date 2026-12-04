package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- activity (Phase 59) ---

func (m *Memstore) ListChainBetween(_ context.Context, since, until time.Time, afterID int64, limit int) ([]store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ChainEvent{}
	for _, ev := range m.chain {
		if ev.ID > afterID && !ev.TS.Before(since) && ev.TS.Before(until) {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

type usageKey struct{ agent, tool, target string }

func (m *Memstore) NoteUse(_ context.Context, agent, tool, target string, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usage == nil {
		m.usage = map[usageKey]*store.Usage{}
	}
	at = at.UTC()
	k := usageKey{agent, tool, target}
	if u, ok := m.usage[k]; ok {
		u.Calls++
		if at.After(u.LastAt) {
			u.LastAt = at
		}
		return false, nil
	}
	m.usage[k] = &store.Usage{Agent: agent, Tool: tool, Target: target, FirstAt: at, LastAt: at, Calls: 1}
	return true, nil
}

func (m *Memstore) ListUsage(_ context.Context, agent string) ([]store.Usage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.Usage{}
	for k, u := range m.usage {
		if k.agent == agent {
			out = append(out, *u)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Target < out[j].Target
	})
	return out, nil
}
