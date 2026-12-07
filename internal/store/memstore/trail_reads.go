package memstore

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
)

// store.TrailReadStore over the one trail (PAMv2's Phase 6), as pgstore reads it.

// trailRows is the trail's rows, oldest first; the caller holds the lock.
func (m *Memstore) trailRows() []auditchain.Event {
	var out []auditchain.Event
	for _, e := range m.audit {
		if e.Chain == store.ChainTrail {
			out = append(out, trailEvent(e))
		}
	}
	return out
}

// ListChain returns the trail's rows oldest first.
func (m *Memstore) ListChain(_ context.Context, limit int) ([]auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.trailRows()
	if limit > 0 && limit < len(rows) {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []auditchain.Event{}
	}
	return rows, nil
}

// ListChainBySession returns one run's rows.
func (m *Memstore) ListChainBySession(_ context.Context, sessionID string) ([]auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []auditchain.Event{}
	if sessionID == "" {
		return out, nil
	}
	for _, e := range m.trailRows() {
		if e.SessionID == sessionID {
			out = append(out, e)
		}
	}
	return out, nil
}

// FindChain returns the rows q finds, newest first.
func (m *Memstore) FindChain(_ context.Context, q store.ChainQuery) ([]auditchain.Event, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.trailRows()
	out := []auditchain.Event{}
next:
	for i := len(rows) - 1; i >= 0 && len(out) < limit; i-- {
		ev := rows[i]
		switch {
		case ev.Action != q.Action, q.Actor != "" && ev.Actor != q.Actor, q.SessionID != "" && ev.SessionID != q.SessionID,
			ev.TS.Before(q.Since), !q.Before.IsZero() && !ev.TS.Before(q.Before):
			continue
		}
		for _, part := range q.Contains {
			if !strings.Contains(ev.Detail, part) {
				continue next
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

// CountChainActions counts an actor's trail rows of the actions since a time.
func (m *Memstore) CountChainActions(_ context.Context, actor string, actions []string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return countActions(m.trailRows(), actor, actions, since), nil
}

// CountAuditActions counts an actor's audit rows of the actions since a time.
func (m *Memstore) CountAuditActions(_ context.Context, actor string, actions []string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := make([]auditchain.Event, 0, len(m.audit))
	for _, e := range m.audit {
		rows = append(rows, auditchain.Event{Actor: e.Actor, Action: e.Action, TS: e.TS})
	}
	return countActions(rows, actor, actions, since), nil
}

func countActions(rows []auditchain.Event, actor string, actions []string, since time.Time) int {
	want := map[string]bool{}
	for _, a := range actions {
		want[a] = true
	}
	n := 0
	for _, ev := range rows {
		if ev.Actor == actor && want[ev.Action] && !ev.TS.Before(since) {
			n++
		}
	}
	return n
}

// AuditBacklog counts the rows after an id, up to max, and the highest id.
func (m *Memstore) AuditBacklog(_ context.Context, after int64, max int) (int, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var rows int
	var head int64
	for _, e := range m.audit {
		if e.ID > after && rows < max {
			rows++
		}
		if e.ID > head {
			head = e.ID
		}
	}
	return rows, head, nil
}

// ListRuns aggregates the trail's runs, latest first.
func (m *Memstore) ListRuns(_ context.Context, limit int) ([]store.RunSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byID := map[string]*store.RunSummary{}
	decidedCount := map[string]int{}
	decided := map[string]bool{}
	for _, a := range store.RunDecidedActions {
		decided[a] = true
	}
	for _, ev := range m.trailRows() {
		if ev.SessionID == "" {
			continue
		}
		r := byID[ev.SessionID]
		if r == nil {
			r = &store.RunSummary{SessionID: ev.SessionID, Agent: ev.Actor, Owner: ev.OnBehalfOf, FirstAt: ev.TS}
			byID[ev.SessionID] = r
		}
		if ev.Client != "" {
			r.Client = ev.Client
		}
		r.LastAt = ev.TS
		r.Events++
		switch {
		case ev.Action == store.RunActionExecuted:
			r.Executed++
		case ev.Action == store.RunActionDenied || ev.Action == store.RunActionApprovalDenied:
			r.Denied++
		case ev.Action == store.RunActionPending:
			r.Pending++
		}
		// A decision settles a parked call whatever else it is: an approver's
		// denial is a denial too, as pgstore counts it.
		if decided[ev.Action] {
			decidedCount[ev.SessionID]++
		}
	}
	out := make([]store.RunSummary, 0, len(byID))
	for _, r := range byID {
		r.Pending -= decidedCount[r.SessionID]
		if r.Pending < 0 {
			r.Pending = 0
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastAt.Equal(out[j].LastAt) {
			return out[i].LastAt.After(out[j].LastAt)
		}
		return out[i].SessionID < out[j].SessionID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListChainBetween returns the trail's rows stamped in [since, until) after
// an id, oldest first.
func (m *Memstore) ListChainBetween(_ context.Context, since, until time.Time, afterID int64, limit int) ([]auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []auditchain.Event{}
	for _, ev := range m.trailRows() {
		if ev.ID > afterID && !ev.TS.Before(since) && ev.TS.Before(until) {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// ReserveAuditIDs makes the next id greater than above; ids never go back.
func (m *Memstore) ReserveAuditIDs(_ context.Context, above int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nextID < above {
		m.nextID = above
	}
	return nil
}
