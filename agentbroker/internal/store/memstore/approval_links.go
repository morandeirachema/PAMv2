package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- approval decision links (Phase 38) ---

func (m *Memstore) CreateApprovalLink(_ context.Context, l *store.ApprovalLink) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.links[l.JTI]; ok {
		return store.ErrConflict
	}
	l.CreatedAt = time.Now().UTC()
	cp := *l
	cp.ExpiresAt, cp.UsedAt = cp.ExpiresAt.UTC(), nil
	m.links[l.JTI] = cp
	return nil
}

// liveLink is the one definition of a spendable link: known, unexpired,
// unused. Unknown, expired and spent are indistinguishable (no oracle).
func (m *Memstore) liveLink(jti string, now time.Time) (store.ApprovalLink, error) {
	l, ok := m.links[jti]
	if !ok || !now.Before(l.ExpiresAt) || l.UsedAt != nil {
		return store.ApprovalLink{}, store.ErrNotFound
	}
	return l, nil
}

func (m *Memstore) PeekApprovalLink(_ context.Context, jti string, now time.Time) (*store.ApprovalLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.liveLink(jti, now)
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (m *Memstore) ConsumeApprovalLink(_ context.Context, jti string, now time.Time) (*store.ApprovalLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.liveLink(jti, now)
	if err != nil {
		return nil, err
	}
	used := now.UTC()
	l.UsedAt = &used
	m.links[jti] = l
	out := l
	return &out, nil
}

func (m *Memstore) DeleteApprovalLinks(_ context.Context, callID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for jti, l := range m.links {
		if l.CallID == callID {
			delete(m.links, jti)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) SweepApprovalLinks(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for jti, l := range m.links {
		if !l.ExpiresAt.After(now) {
			delete(m.links, jti)
			n++
		}
	}
	return n, nil
}
