package memstore

import (
	"context"
	"time"
)

// --- modern runs (Phase 55) ---

type modernRun struct {
	run  string
	last time.Time
}

func (m *Memstore) TouchModernRun(_ context.Context, key, fresh string, now time.Time, idle time.Duration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.modernRuns[key]
	if !ok || !r.last.After(now.Add(-idle)) {
		r.run = fresh
	}
	if now.After(r.last) {
		r.last = now
	}
	m.modernRuns[key] = r
	return r.run, nil
}

func (m *Memstore) SweepModernRuns(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, r := range m.modernRuns {
		if r.last.Before(before) {
			delete(m.modernRuns, k)
			n++
		}
	}
	return n, nil
}
