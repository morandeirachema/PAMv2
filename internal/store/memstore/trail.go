package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
)

// The one trail (store.TrailStore, PAMv2's Phase 6), over the audit rows of
// ChainTrail, as pgstore keeps it.

// SetTrail makes every AppendAudit a row of the one trail, chained by c.
func (m *Memstore) SetTrail(c *auditchain.Chain) { m.trail.Store(c) }

func trailEvent(e store.AuditEvent) auditchain.Event {
	return auditchain.Event{ID: e.ID, TS: e.TS, Actor: e.Actor, OnBehalfOf: e.OnBehalfOf, Action: e.Action, Detail: e.Detail,
		Scope: e.Scope, SessionID: e.SessionID, Client: e.Client, PrevHash: append([]byte(nil), e.PrevHash...), HMAC: append([]byte(nil), e.HMAC...)}
}

// AppendChainLinked writes the row link makes of the trail's head, under the lock.
func (m *Memstore) AppendChainLinked(_ context.Context, link func(head *auditchain.Event) auditchain.Event) (auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var head *auditchain.Event
	for i := len(m.audit) - 1; i >= 0; i-- {
		if m.audit[i].Chain == store.ChainTrail {
			h := trailEvent(m.audit[i])
			head = &h
			break
		}
	}
	ev := link(head)
	ev.ID = m.id()
	ev.TS = time.Now().UTC()
	if n := len(m.audit); n > 0 && !ev.TS.After(m.audit[n-1].TS) {
		ev.TS = m.audit[n-1].TS.Add(time.Microsecond) // strictly after, as AppendAudit keeps it
	}
	m.audit = append(m.audit, store.AuditEvent{ID: ev.ID, TS: ev.TS, Actor: ev.Actor, OnBehalfOf: ev.OnBehalfOf, Action: ev.Action,
		Detail: ev.Detail, Scope: ev.Scope, SessionID: ev.SessionID, Client: ev.Client, PrevHash: ev.PrevHash, HMAC: ev.HMAC,
		Chain: store.ChainTrail})
	m.indexLocked(m.audit[len(m.audit)-1])
	return ev, nil
}

// ListChainAfter returns the trail's rows after an id, in id order.
func (m *Memstore) ListChainAfter(_ context.Context, afterID int64, limit int) ([]auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auditchain.Event
	for _, e := range m.audit {
		if e.Chain == store.ChainTrail && e.ID > afterID {
			out = append(out, trailEvent(e))
			if limit > 0 && len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// GetChainHead returns the trail's last row.
func (m *Memstore) GetChainHead(_ context.Context) (*auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.audit) - 1; i >= 0; i-- {
		if m.audit[i].Chain == store.ChainTrail {
			h := trailEvent(m.audit[i])
			return &h, nil
		}
	}
	return nil, nil
}

// DeleteTrailAfter deletes every row of the trail after id and says how many:
// what somebody with the database's password can do to a chain, which then
// still verifies (PAMv2's Phase 25). It is not part of store.Store; it is here
// for the tests that prove an exported checkpoint notices.
func (m *Memstore) DeleteTrailAfter(id int64) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.audit[:0]
	n := 0
	for _, e := range m.audit {
		if e.Chain == store.ChainTrail && e.ID > id {
			n++
			continue
		}
		kept = append(kept, e)
	}
	m.audit = kept
	return n
}

// ChainAnchor is the anchor the trail was last cut behind (PAMv2's Phase 17).
func (m *Memstore) ChainAnchor(_ context.Context) (int64, []byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.anchorHead == nil {
		return 0, nil, false, nil
	}
	return m.anchorThrough, append([]byte(nil), m.anchorHead...), true, nil
}

// LastChainBefore is the trail's last row written before t, or nil.
func (m *Memstore) LastChainBefore(_ context.Context, t time.Time) (*auditchain.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.audit) - 1; i >= 0; i-- {
		if e := m.audit[i]; e.Chain == store.ChainTrail && e.TS.Before(t) {
			ev := trailEvent(e)
			return &ev, nil
		}
	}
	return nil, nil
}

// CutTrail deletes the trail's rows through throughID and keeps the anchor.
func (m *Memstore) CutTrail(_ context.Context, throughID int64, head []byte) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.audit[:0]
	var n int64
	for _, e := range m.audit {
		if e.Chain == store.ChainTrail && e.ID <= throughID {
			n++
			continue
		}
		kept = append(kept, e)
	}
	m.audit = kept
	m.anchorThrough, m.anchorHead = throughID, append([]byte(nil), head...)
	return n, nil
}
