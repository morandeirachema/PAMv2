package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- agent registry (Phase 19) ---

func (m *Memstore) UpdateAgentKeyContext(_ context.Context, id int64, purpose, kind, environment string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	k.Purpose, k.Kind, k.Environment = purpose, kind, environment
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) SetAgentKeyOwner(_ context.Context, id int64, owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	k.Owner = owner
	m.agentKeys[id] = k
	return nil
}

// RetireAgentKey is terminal: the row stays (so the name is never reused and
// the trail keeps its subject) but nothing can authenticate as it again.
func (m *Memstore) RetireAgentKey(_ context.Context, id int64, at time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return 0, store.ErrNotFound
	}
	if k.RetiredAt != nil {
		return 0, store.ErrConflict
	}
	at = at.UTC()
	k.RetiredAt, k.Disabled, k.TokenHash = &at, true, store.RetiredTokenHash(id)
	m.agentKeys[id] = k
	removed := 0
	for gid, g := range m.grants {
		if g.Agent == k.Name {
			delete(m.grants, gid)
			removed++
		}
	}
	return removed, nil
}
