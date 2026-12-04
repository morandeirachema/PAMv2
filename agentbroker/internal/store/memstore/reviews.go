package memstore

import (
	"context"
	"sort"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- reviews (Phase 25) ---

func certKey(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }

func (m *Memstore) PutCertification(_ context.Context, c *store.Certification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	cp.At, cp.Until = cp.At.UTC(), cp.Until.UTC()
	m.certs[certKey(c.Kind, c.SubjectID)] = cp
	return nil
}

func (m *Memstore) ListCertifications(_ context.Context, now time.Time) ([]store.Certification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.Certification, 0, len(m.certs))
	for _, c := range m.certs {
		if c.Until.After(now) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].SubjectID < out[j].SubjectID
	})
	return out, nil
}
