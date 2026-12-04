package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// CountAuditActions is the primary-trail twin of CountChainActions (Phase 24):
// rows by this actor with one of the actions, on or after since.
func (m *Memstore) CountAuditActions(_ context.Context, actor string, actions []string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]bool{}
	for _, a := range actions {
		want[a] = true
	}
	n := 0
	for _, ev := range m.audit {
		if ev.Actor == actor && want[ev.Action] && !ev.TS.Before(since) {
			n++
		}
	}
	return n, nil
}

var _ store.AuditCountStore = (*Memstore)(nil)
