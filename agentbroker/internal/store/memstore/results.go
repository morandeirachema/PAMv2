package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- retained call results (Phase 32) ---

func (m *Memstore) PutCallResult(_ context.Context, r *store.CallResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.results[r.CallID]; ok {
		return store.ErrConflict
	}
	r.CreatedAt = time.Now().UTC()
	cp := *r
	cp.ExpiresAt = cp.ExpiresAt.UTC()
	m.results[r.CallID] = cp
	return nil
}

func (m *Memstore) GetCallResult(_ context.Context, callID string) (*store.CallResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.results[callID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &r, nil
}

func (m *Memstore) SweepCallResults(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, r := range m.results {
		if !r.ExpiresAt.After(now) {
			delete(m.results, id)
			n++
		}
	}
	return n, nil
}
