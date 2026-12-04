package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- questions put to approvers' authenticators (Phase 67) ---

func cloneBackchannel(r store.BackchannelRequest) store.BackchannelRequest {
	if r.AskedAt != nil {
		t := *r.AskedAt
		r.AskedAt = &t
	}
	return r
}

func (m *Memstore) CreateBackchannelRequest(_ context.Context, r *store.BackchannelRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.backchannel {
		if e.CallID == r.CallID && e.Approver == r.Approver {
			return store.ErrConflict
		}
	}
	r.ID, r.CreatedAt = m.id(), time.Now().UTC()
	cp := cloneBackchannel(*r)
	cp.NextAt, cp.ExpiresAt = cp.NextAt.UTC(), cp.ExpiresAt.UTC()
	m.backchannel[r.ID] = cp
	return nil
}

func (m *Memstore) ClaimBackchannelRequests(_ context.Context, now time.Time, lease time.Duration, limit int) ([]store.BackchannelRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var due []store.BackchannelRequest
	for _, r := range m.backchannel {
		if !r.NextAt.After(now) && now.Before(r.ExpiresAt) {
			due = append(due, r)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].NextAt.Equal(due[j].NextAt) {
			return due[i].NextAt.Before(due[j].NextAt)
		}
		return due[i].ID < due[j].ID
	})
	if len(due) > limit {
		due = due[:limit]
	}
	out := make([]store.BackchannelRequest, 0, len(due))
	for _, r := range due {
		r.NextAt = now.Add(lease).UTC()
		m.backchannel[r.ID] = r
		out = append(out, cloneBackchannel(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memstore) BeginBackchannelAsk(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.backchannel[id]
	if !ok {
		return store.ErrNotFound
	}
	for _, e := range m.backchannel {
		if e.ID != id && e.Asking && e.Approver == r.Approver {
			return store.ErrConflict
		}
	}
	r.Asking = true
	m.backchannel[id] = r
	return nil
}

func (m *Memstore) SaveBackchannelRequest(_ context.Context, r *store.BackchannelRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.backchannel[r.ID]
	if !ok {
		return store.ErrNotFound
	}
	cp := cloneBackchannel(*r)
	cur.AuthReqEnc, cur.Interval, cur.NextAt, cur.AskedAt, cur.ExpiresAt = cp.AuthReqEnc, cp.Interval, cp.NextAt.UTC(), cp.AskedAt, cp.ExpiresAt.UTC()
	m.backchannel[r.ID] = cur
	return nil
}

func (m *Memstore) TakeBackchannelRequest(_ context.Context, id int64) (*store.BackchannelRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.backchannel[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	delete(m.backchannel, id)
	cp := cloneBackchannel(r)
	return &cp, nil
}

func (m *Memstore) DeleteBackchannelRequests(_ context.Context, callID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, r := range m.backchannel {
		if r.CallID == callID {
			delete(m.backchannel, id)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) ListBackchannelRequests(_ context.Context) ([]store.BackchannelRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.BackchannelRequest, 0, len(m.backchannel))
	for _, r := range m.backchannel {
		out = append(out, cloneBackchannel(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memstore) SweepBackchannelRequests(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, r := range m.backchannel {
		if !now.Before(r.ExpiresAt) {
			delete(m.backchannel, id)
			n++
		}
	}
	return n, nil
}
