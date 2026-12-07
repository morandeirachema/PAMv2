package auditchain

import (
	"context"
	"sync"
	"time"
)

// memStore is a Store in memory for the tests: rows in id order, the append
// linked to the head under a lock, as a real store links it under its own.
type memStore struct {
	mu   sync.Mutex
	rows []Event
}

func newMemStore() *memStore { return &memStore{} }

func (m *memStore) AppendChainLinked(_ context.Context, link func(head *Event) Event) (Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var head *Event
	if n := len(m.rows); n > 0 {
		h := m.rows[n-1]
		head = &h
	}
	ev := link(head)
	ev.ID = int64(len(m.rows) + 1)
	ev.TS = time.Now().UTC()
	m.rows = append(m.rows, ev)
	return ev, nil
}

func (m *memStore) ListChainAfter(_ context.Context, afterID int64, limit int) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Event
	for _, ev := range m.rows {
		if ev.ID > afterID {
			out = append(out, ev)
			if limit > 0 && len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (m *memStore) GetChainHead(context.Context) (*Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) == 0 {
		return nil, nil
	}
	h := m.rows[len(m.rows)-1]
	return &h, nil
}

// ListChain is every row, oldest first (the tests read a chain whole).
func (m *memStore) ListChain(ctx context.Context, _ int) ([]Event, error) {
	return m.ListChainAfter(ctx, 0, 0)
}
