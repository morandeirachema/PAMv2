package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/store"
)

// --- user subjects (Phase 50) ---

func (m *Memstore) BindUserSubject(_ context.Context, b *store.UserSubject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[b.UserID]; !ok {
		return store.ErrNotFound
	}
	for _, e := range m.subjects {
		if e.Issuer == b.Issuer && e.Subject == b.Subject {
			return store.ErrConflict
		}
	}
	b.ID, b.CreatedAt = m.id(), time.Now().UTC()
	m.subjects[b.ID] = *b
	return nil
}

func (m *Memstore) UnbindUserSubject(_ context.Context, userID, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.subjects[id]; !ok || b.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.subjects, id)
	return nil
}

func (m *Memstore) UserBySubject(_ context.Context, issuer, subject string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.subjects {
		if b.Issuer == issuer && b.Subject == subject {
			u, ok := m.users[b.UserID]
			if !ok {
				return nil, store.ErrNotFound
			}
			c := cloneUser(u)
			return &c, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListUserSubjects(_ context.Context) ([]store.UserSubject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sortedByID(m.subjects, func(b store.UserSubject) int64 { return b.ID }), nil
}
