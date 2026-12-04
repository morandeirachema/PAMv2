package memstore

import (
	"context"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- workload identity bindings (Phase 26) ---

func (m *Memstore) GetAgentKeyByBinding(_ context.Context, issuer, actorIssuer, subject string) (*store.AgentKey, error) {
	if issuer == "" || subject == "" {
		return nil, store.ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.agentKeys {
		if k.RetiredAt == nil && k.Issuer == issuer && k.ActorIssuer == actorIssuer && k.Subject == subject {
			k = cloneKey(k)
			return &k, nil
		}
	}
	return nil, store.ErrNotFound
}
