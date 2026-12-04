package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- pending drops (Phase 60) ---

func (m *Memstore) AddPendingDrop(_ context.Context, d *store.PendingDrop) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingDrops == nil {
		m.pendingDrops = map[int64]store.PendingDrop{}
	}
	for _, x := range m.pendingDrops {
		if x.Login == d.Login {
			return store.ErrConflict
		}
	}
	d.ID, d.CreatedAt, d.Attempts, d.LastError, d.LastTryAt = m.id(), time.Now().UTC(), 0, "", nil
	m.pendingDrops[d.ID] = *d
	return nil
}

func (m *Memstore) ListPendingDrops(context.Context) ([]store.PendingDrop, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.PendingDrop, 0, len(m.pendingDrops))
	for _, d := range m.pendingDrops {
		if d.LastTryAt != nil {
			at := *d.LastTryAt
			d.LastTryAt = &at
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Memstore) ClaimPendingDrop(_ context.Context, id int64, now, staleBefore time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.pendingDrops[id]
	if !ok {
		return store.ErrNotFound
	}
	if d.LastTryAt != nil && !d.LastTryAt.Before(staleBefore) {
		return store.ErrConflict
	}
	at := now.UTC()
	d.Attempts, d.LastTryAt = d.Attempts+1, &at
	m.pendingDrops[id] = d
	return nil
}

func (m *Memstore) NotePendingDropFailed(_ context.Context, id int64, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.pendingDrops[id]
	if !ok {
		return store.ErrNotFound
	}
	d.LastError = reason
	m.pendingDrops[id] = d
	return nil
}

func (m *Memstore) DeletePendingDrop(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pendingDrops[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.pendingDrops, id)
	return nil
}
