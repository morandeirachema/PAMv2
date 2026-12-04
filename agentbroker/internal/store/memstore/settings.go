package memstore

import (
	"context"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- settings (Phase 22) ---

func (m *Memstore) GetSetting(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.settings[key]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}

func (m *Memstore) PutSetting(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings[key] = value
	return nil
}

func (m *Memstore) SwapSetting(_ context.Context, key, old, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.settings[key]
	if (old == "" && ok) || (old != "" && (!ok || cur != old)) {
		return store.ErrConflict
	}
	m.settings[key] = value
	return nil
}
