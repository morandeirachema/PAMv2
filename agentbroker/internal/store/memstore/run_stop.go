package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- stopped runs and shared signals (Phase 57) ---

type signalKey struct{ issuer, subject string }

func (m *Memstore) StopRun(_ context.Context, r *store.StoppedRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.stoppedRuns[r.RunID]; ok {
		return store.ErrConflict
	}
	r.StoppedAt = time.Now().UTC()
	m.stoppedRuns[r.RunID] = *r
	return nil
}

func (m *Memstore) GetStoppedRun(_ context.Context, runID string) (*store.StoppedRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.stoppedRuns[runID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &r, nil
}

func (m *Memstore) ListStoppedRuns(_ context.Context) ([]store.StoppedRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.StoppedRun, 0, len(m.stoppedRuns))
	for _, r := range m.stoppedRuns {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StoppedAt.Equal(out[j].StoppedAt) {
			return out[i].StoppedAt.After(out[j].StoppedAt)
		}
		return out[i].RunID < out[j].RunID
	})
	return out, nil
}

func (m *Memstore) UnstopRun(_ context.Context, runID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.stoppedRuns[runID]; !ok {
		return store.ErrNotFound
	}
	delete(m.stoppedRuns, runID)
	return nil
}

func (m *Memstore) SpendSET(_ context.Context, issuer, jti string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := signalKey{issuer, jti}
	if _, ok := m.spentSETs[k]; ok {
		return store.ErrConflict
	}
	m.spentSETs[k] = at.UTC()
	return nil
}

func (m *Memstore) ForgetSET(_ context.Context, issuer, jti string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.spentSETs[signalKey{issuer, jti}]; !ok {
		return store.ErrNotFound
	}
	delete(m.spentSETs, signalKey{issuer, jti})
	return nil
}

func (m *Memstore) SweepSpentSETs(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, at := range m.spentSETs {
		if at.Before(before) {
			delete(m.spentSETs, k)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) signal(issuer, subject string) store.SubjectSignal {
	g, ok := m.signals[signalKey{issuer, subject}]
	if !ok {
		g = store.SubjectSignal{Issuer: issuer, Subject: subject}
	}
	g.UpdatedAt = time.Now().UTC()
	return g
}

func (m *Memstore) RevokeSubjectBefore(_ context.Context, issuer, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.signal(issuer, subject)
	if at = at.UTC(); g.NotBefore == nil || at.After(*g.NotBefore) {
		g.NotBefore = &at
	}
	m.signals[signalKey{issuer, subject}] = g
	return nil
}

func (m *Memstore) SetSubjectDisabled(_ context.Context, issuer, subject string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.signal(issuer, subject)
	g.Disabled = disabled
	m.signals[signalKey{issuer, subject}] = g
	return nil
}

func (m *Memstore) PurgeSubject(_ context.Context, issuer, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.signal(issuer, subject)
	g.Purged = true
	m.signals[signalKey{issuer, subject}] = g
	return nil
}

func (m *Memstore) GetSubjectSignal(_ context.Context, issuer, subject string) (*store.SubjectSignal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.signals[signalKey{issuer, subject}]
	if !ok {
		return nil, store.ErrNotFound
	}
	if g.NotBefore != nil {
		nb := *g.NotBefore
		g.NotBefore = &nb
	}
	return &g, nil
}
