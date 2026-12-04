package memstore

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- plans (Phase 58) ---

func clonePlan(p store.Plan) store.Plan {
	p.Steps = append([]store.PlanStep(nil), p.Steps...)
	for i := range p.Steps {
		p.Steps[i].Args = append(json.RawMessage(nil), p.Steps[i].Args...)
		p.Steps[i].Approvers = append([]string(nil), p.Steps[i].Approvers...)
	}
	if p.ApprovedAt != nil {
		at := *p.ApprovedAt
		p.ApprovedAt = &at
	}
	if p.ExpiresAt != nil {
		at := *p.ExpiresAt
		p.ExpiresAt = &at
	}
	return p
}

func (m *Memstore) CreatePlan(_ context.Context, p *store.Plan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.plans[p.CallID]; ok {
		return store.ErrConflict
	}
	p.CreatedAt = time.Now().UTC()
	m.plans[p.CallID] = clonePlan(*p)
	return nil
}

func (m *Memstore) GetPlan(_ context.Context, callID string) (*store.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.plans[callID]
	if !ok {
		return nil, store.ErrNotFound
	}
	c := clonePlan(p)
	return &c, nil
}

func (m *Memstore) ActivatePlan(_ context.Context, callID, approvedBy string, at, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.plans[callID]
	if !ok {
		return store.ErrNotFound
	}
	if p.ApprovedAt != nil {
		return store.ErrConflict
	}
	at, expires = at.UTC(), expires.UTC()
	p.ApprovedBy, p.ApprovedAt, p.ExpiresAt = approvedBy, &at, &expires
	m.plans[callID] = p
	return nil
}

func (m *Memstore) SpendPlanStep(_ context.Context, sm store.StepMatch, callID string, now time.Time) (string, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.plans))
	for id, p := range m.plans {
		if p.Subject == sm.Subject && p.RunID == sm.Run && p.ApprovedAt != nil && p.ExpiresAt != nil && p.ExpiresAt.After(now) {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := m.plans[ids[i]], m.plans[ids[j]]
		if !a.ApprovedAt.Equal(*b.ApprovedAt) {
			return a.ApprovedAt.Before(*b.ApprovedAt)
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		p := m.plans[id]
		for i, st := range p.Steps {
			if st.Tool == sm.Tool && st.ArgsHash == sm.ArgsHash && st.RuleID == sm.RuleID && sameSet(st.Approvers, sm.Approvers) && st.ToolVersion == sm.ToolVersion && st.NeedsApproval && st.UsedAt == nil {
				used := now.UTC()
				p.Steps[i].UsedAt, p.Steps[i].UsedBy = &used, callID
				m.plans[id] = p
				return id, st.Index, nil
			}
		}
	}
	return "", 0, store.ErrNotFound
}

func (m *Memstore) EndPlan(_ context.Context, tokenHash, subject string, now time.Time) (*store.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	for id, p := range m.plans {
		if tokenHash != "" && p.TokenHash == tokenHash && p.Subject == subject && p.ApprovedAt != nil && p.ExpiresAt != nil && p.ExpiresAt.After(now) {
			p.ExpiresAt = &now
			m.plans[id] = p
			c := clonePlan(p)
			return &c, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) DeletePlan(_ context.Context, callID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.plans[callID]; !ok {
		return store.ErrNotFound
	}
	delete(m.plans, callID)
	return nil
}

func (m *Memstore) SweepPlans(_ context.Context, before, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, p := range m.plans {
		if p.CreatedAt.Before(before) && (p.ExpiresAt == nil || !p.ExpiresAt.After(now)) {
			delete(m.plans, id)
			n++
		}
	}
	return n, nil
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			return false
		}
	}
	return true
}
