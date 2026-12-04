package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- credential rotation (Phase 36) ---

func (m *Memstore) RotateCredentialSecret(_ context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return store.ErrNotFound
	}
	if c.SecretEnc != oldEnc {
		return store.ErrConflict
	}
	at = at.UTC()
	c.SecretEnc, c.RotatedAt = newEnc, &at
	m.creds[id] = c
	return nil
}

// cloneCred copies the time pointer so a caller cannot mutate a stored row.
func cloneCred(c store.Credential) store.Credential {
	if c.ConnectedAt != nil {
		t := *c.ConnectedAt
		c.ConnectedAt = &t
	}
	if c.RotatedAt != nil {
		t := *c.RotatedAt
		c.RotatedAt = &t
	}
	return c
}
