package memstore

import (
	"context"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/internal/store"
)

// indexLocked applies one trail row to the index of sessions and runs
// (PAMv2's Phase 17). The caller holds m.mu.
func (m *Memstore) indexLocked(ev store.AuditEvent) {
	c := store.SessionChangeOf(ev)
	at := c.At
	switch c.Kind {
	case store.ChangeOpen:
		m.sessionIndex = append(m.sessionIndex, store.SessionRecord{ID: m.id(), Kind: store.SessionKindPerson, Actor: c.Actor,
			Target: c.Target, Protocol: c.Protocol, StartedAt: at, Outcome: store.OutcomeOpen, FirstEventID: c.EventID, LastEventID: c.EventID})
	case store.ChangeRefused:
		m.sessionIndex = append(m.sessionIndex, store.SessionRecord{ID: m.id(), Kind: store.SessionKindPerson, Actor: c.Actor,
			Target: c.Target, Protocol: c.Protocol, StartedAt: at, EndedAt: &at, Outcome: store.OutcomeRefused, FirstEventID: c.EventID, LastEventID: c.EventID})
	case store.ChangeClose, store.ChangeRecord:
		for i := len(m.sessionIndex) - 1; i >= 0; i-- {
			r := &m.sessionIndex[i]
			if r.Kind != store.SessionKindPerson || r.Outcome == store.OutcomeRefused || r.Actor != c.Actor || !strings.EqualFold(r.Target, c.Target) {
				continue
			}
			if c.Kind == store.ChangeClose {
				if r.Outcome != store.OutcomeOpen {
					continue
				}
				r.EndedAt, r.Outcome = &at, store.OutcomeEnded
			} else {
				r.Recorded = true
			}
			r.LastEventID = c.EventID
			return
		}
	case store.ChangeCall:
		for i := len(m.sessionIndex) - 1; i >= 0; i-- {
			r := &m.sessionIndex[i]
			if r.Kind == store.SessionKindAgent && r.Run == c.Run && r.Actor == c.Actor {
				store.ApplyCall(r, c)
				return
			}
		}
		r := store.SessionRecord{ID: m.id(), Kind: store.SessionKindAgent, Actor: c.Actor, Protocol: c.Protocol, Run: c.Run,
			StartedAt: at, FirstEventID: c.EventID}
		store.ApplyCall(&r, c)
		m.sessionIndex = append(m.sessionIndex, r)
	}
}

// SearchSessions answers a query of the index, newest first.
func (m *Memstore) SearchSessions(_ context.Context, q store.SessionQuery) ([]store.SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := store.SessionPageLimit(q.Limit)
	out := []store.SessionRecord{}
	for i := len(m.sessionIndex) - 1; i >= 0 && len(out) < limit; i-- {
		if r := m.sessionIndex[i]; q.Matches(r) {
			r.EndedAt = cloneTimePtr(r.EndedAt)
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, func(a, b store.SessionRecord) int { return int(b.ID - a.ID) })
	return out, nil
}

// QueryAudit is ListAudit filtered and paged, newest first.
func (m *Memstore) QueryAudit(_ context.Context, q store.AuditQuery) ([]store.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := store.ClampAuditLimit(q.Limit)
	out := []store.AuditEvent{}
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		if q.Matches(m.audit[i]) {
			out = append(out, m.audit[i])
		}
	}
	return out, nil
}
