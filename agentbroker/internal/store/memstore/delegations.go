package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- delegations (Phase 31) ---

// cloneDelegation copies the slice and the time pointer so a caller cannot
// mutate stored rows.
func cloneDelegation(d store.Delegation) store.Delegation {
	d.Tools = append([]string{}, d.Tools...)
	if d.RevokedAt != nil {
		t := *d.RevokedAt
		d.RevokedAt = &t
	}
	return d
}

func (m *Memstore) CreateDelegation(_ context.Context, d *store.Delegation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.delegations {
		if e.TokenHash == d.TokenHash {
			return store.ErrConflict
		}
	}
	d.ID, d.CreatedAt = m.id(), time.Now().UTC()
	d.ExpiresAt = d.ExpiresAt.UTC()
	m.delegations[d.ID] = cloneDelegation(*d)
	return nil
}

func (m *Memstore) GetDelegation(_ context.Context, id int64) (*store.Delegation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.delegations[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	d = cloneDelegation(d)
	return &d, nil
}

func (m *Memstore) GetDelegationByTokenHash(_ context.Context, hash string) (*store.Delegation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if hash == "" {
		return nil, store.ErrNotFound
	}
	for _, d := range m.delegations {
		if d.TokenHash == hash {
			d = cloneDelegation(d)
			return &d, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListDelegations(context.Context) ([]store.Delegation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.Delegation, 0, len(m.delegations))
	for _, d := range m.delegations {
		out = append(out, cloneDelegation(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memstore) RevokeDelegation(_ context.Context, id int64, by string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.delegations[id]
	if !ok {
		return store.ErrNotFound
	}
	if d.RevokedAt != nil {
		return store.ErrConflict
	}
	at = at.UTC()
	d.RevokedAt, d.RevokedBy = &at, by
	m.delegations[id] = d
	return nil
}

func (m *Memstore) SweepExpiredDelegations(_ context.Context, now time.Time) ([]store.Delegation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var gone []store.Delegation
	for id, d := range m.delegations {
		if !now.Before(d.ExpiresAt) {
			gone = append(gone, cloneDelegation(d))
			delete(m.delegations, id)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].ID < gone[j].ID })
	return gone, nil
}
