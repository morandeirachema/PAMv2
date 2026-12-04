package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- proofs of possession (Phase 65) ---

type proofKey struct{ jkt, jti string }

func (m *Memstore) SetAgentKeyDPoP(_ context.Context, id int64, required bool, jkt string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	k.DPoPRequired, k.DPoPJKT = required, jkt
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) SpendDPoPProof(_ context.Context, jkt, jti string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, seen := m.proofs[proofKey{jkt, jti}]; seen {
		return store.ErrConflict
	}
	m.proofs[proofKey{jkt, jti}] = expiresAt
	return nil
}

func (m *Memstore) SweepDPoPProofs(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, exp := range m.proofs {
		if exp.Before(before) {
			delete(m.proofs, k)
			n++
		}
	}
	return n, nil
}
