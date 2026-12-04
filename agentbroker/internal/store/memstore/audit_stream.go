package memstore

import (
	"context"
	"sort"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- audit stream (Phase 39) ---

// ListAuditAfter reads the trail forward. Rows are appended under the lock with
// increasing ids, so every row is visible the moment its id exists and there
// is no in-flight gap to wait on (ids are shared with the other tables, so the
// trail's own ids are not contiguous).
func (m *Memstore) ListAuditAfter(_ context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit = store.ClampAuditLimit(limit)
	i := sort.Search(len(m.audit), func(i int) bool { return m.audit[i].ID > after })
	end := i + limit
	if end > len(m.audit) {
		end = len(m.audit)
	}
	out := make([]store.AuditEvent, end-i)
	copy(out, m.audit[i:end])
	return out, nil
}

func (m *Memstore) AuditBacklog(_ context.Context, after int64, max int) (int, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var head int64
	if n := len(m.audit); n > 0 {
		head = m.audit[n-1].ID
	}
	if max <= 0 {
		return 0, head, nil
	}
	i := sort.Search(len(m.audit), func(i int) bool { return m.audit[i].ID > after })
	rows := len(m.audit) - i
	if rows > max {
		rows = max
	}
	return rows, head, nil
}
