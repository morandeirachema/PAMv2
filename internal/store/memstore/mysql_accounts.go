package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// AddMySQLAccount records an account about to be made (PAMv2's Phase 34).
func (m *Memstore) AddMySQLAccount(_ context.Context, a *store.MySQLAccount) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.mysqlAccounts {
		if e.Account == a.Account {
			return store.ErrConflict
		}
	}
	now := time.Now().UTC()
	a.ID, a.CreatedAt, a.SeenAt = m.id(), now, now
	a.Attempts, a.LastError, a.TriedAt = 0, "", nil
	m.mysqlAccounts[a.ID] = *a
	return nil
}

// TouchMySQLAccount sets a row's last beat.
func (m *Memstore) TouchMySQLAccount(_ context.Context, id int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.mysqlAccounts[id]
	if !ok {
		return store.ErrNotFound
	}
	a.SeenAt = at.UTC()
	m.mysqlAccounts[id] = a
	return nil
}

// ListMySQLAccounts returns every row, by id.
func (m *Memstore) ListMySQLAccounts(_ context.Context) ([]store.MySQLAccount, error) {
	out := listRows(m, m.mysqlAccounts, func(a store.MySQLAccount) int64 { return a.ID }, nil)
	for i := range out {
		if out[i].TriedAt != nil {
			t := *out[i].TriedAt
			out[i].TriedAt = &t
		}
	}
	return out, nil
}

// NoteMySQLAccountFailed counts a drop that failed.
func (m *Memstore) NoteMySQLAccountFailed(_ context.Context, id int64, at time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.mysqlAccounts[id]
	if !ok {
		return store.ErrNotFound
	}
	t := at.UTC()
	a.Attempts++
	a.LastError, a.TriedAt = reason, &t
	m.mysqlAccounts[id] = a
	return nil
}

// DeleteMySQLAccount forgets an account that is gone.
func (m *Memstore) DeleteMySQLAccount(_ context.Context, id int64) error {
	return deleteRow(m, m.mysqlAccounts, id)
}
