package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- grant lifecycle (Phase 23) ---

// cloneGrant copies the time pointers and the namespaces (Phase 40) so a
// caller cannot mutate stored rows.
func cloneGrant(g store.TargetGrant) store.TargetGrant {
	if len(g.Namespaces) == 0 {
		g.Namespaces = nil
	} else {
		g.Namespaces = append([]string(nil), g.Namespaces...)
	}
	if g.ExpiresAt != nil {
		t := *g.ExpiresAt
		g.ExpiresAt = &t
	}
	if g.LastUsedAt != nil {
		t := *g.LastUsedAt
		g.LastUsedAt = &t
	}
	return g
}

func (m *Memstore) TouchGrant(_ context.Context, id int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return store.ErrNotFound
	}
	at = at.UTC()
	g.LastUsedAt = &at
	m.grants[id] = g
	return nil
}

func (m *Memstore) SweepExpiredGrants(_ context.Context, now time.Time) ([]store.TargetGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var gone []store.TargetGrant
	for id, g := range m.grants {
		if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
			gone = append(gone, cloneGrant(g))
			delete(m.grants, id)
		}
	}
	return gone, nil
}

func (m *Memstore) DeleteGrantFor(_ context.Context, targetID int64, agent string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, g := range m.grants {
		if g.TargetID == targetID && g.Agent == agent {
			delete(m.grants, id)
			return nil
		}
	}
	return store.ErrNotFound
}
