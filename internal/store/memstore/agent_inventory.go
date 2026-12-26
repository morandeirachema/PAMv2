package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// The agent broker's inventory methods (store.AgentInventoryStore, PAMv2's
// Phase 5), matching pgstore's conditional statements.

// GetTargetByName returns the target of exactly that name.
func (m *Memstore) GetTargetByName(_ context.Context, name string) (*store.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.targets {
		if t.Name == name {
			t.DisabledAt = cloneTimePtr(t.DisabledAt)
			t.Allow = append([]string(nil), t.Allow...)
			return &t, nil
		}
	}
	return nil, store.ErrNotFound
}

// DisableTarget marks the target stopped, only while it is not.
func (m *Memstore) DisableTarget(_ context.Context, id int64, at time.Time, by, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[id]
	switch {
	case !ok:
		return store.ErrNotFound
	case t.DisabledAt != nil:
		return store.ErrConflict
	}
	at = at.UTC()
	t.DisabledAt, t.DisabledBy, t.DisabledReason = &at, by, reason
	m.targets[id] = t
	return nil
}

// EnableTarget clears the stop, only on a stopped target.
func (m *Memstore) EnableTarget(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[id]
	switch {
	case !ok:
		return store.ErrNotFound
	case t.DisabledAt == nil:
		return store.ErrConflict
	}
	t.DisabledAt, t.DisabledBy, t.DisabledReason = nil, "", ""
	m.targets[id] = t
	return nil
}

// ReserveCredentialID takes the next id of the store's one sequence.
func (m *Memstore) ReserveCredentialID(_ context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.id(), nil
}

// SwapCredentialSecret replaces the secret only while the row holds oldEnc.
func (m *Memstore) SwapCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if ok && c.SharedAccountID != nil { // the account's envelope, once for all (PAMv2's Phase 18)
		a := m.sharedAccounts[*c.SharedAccountID]
		if a.SecretEnc != oldEnc {
			return store.ErrConflict
		}
		at = at.UTC()
		a.SecretEnc, a.RotatedAt, a.RestoredAt = newEnc, &at, nil
		m.sharedAccounts[a.ID] = a
		m.noteRotationLocked(ctx, c, at)
		return nil
	}
	switch {
	case !ok:
		return store.ErrNotFound
	case c.SecretEnc != oldEnc:
		return store.ErrConflict
	}
	at = at.UTC()
	c.SecretEnc, c.RotatedAt, c.RestoredAt = newEnc, &at, nil
	c.DoubleLockHolder, c.DoubleLockVerifier, c.DoubleLockEnc = "", "", ""
	m.creds[id] = c
	m.noteRotationLocked(ctx, c, at)
	return nil
}

// ConnectCredential completes an OAuth login on an unconnected credential.
func (m *Memstore) ConnectCredential(_ context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	switch {
	case !ok:
		return store.ErrNotFound
	case c.SecretEnc != oldEnc || c.ConnectedAt != nil:
		return store.ErrConflict
	}
	at = at.UTC()
	c.SecretEnc, c.Scope, c.ConnectedAt = newEnc, scope, &at
	m.creds[id] = c
	return nil
}

// SetScopeChallenge records the scope on an oauth_login credential.
func (m *Memstore) SetScopeChallenge(_ context.Context, id int64, scope string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok || c.SecretType != "oauth_login" {
		return store.ErrNotFound
	}
	c.ScopeChallenge = scope
	m.creds[id] = c
	return nil
}

// TouchTargetGrant stamps LastUsedAt.
func (m *Memstore) TouchTargetGrant(_ context.Context, id int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return store.ErrNotFound
	}
	at = at.UTC()
	g.LastUsedAt = &at
	m.grants[id] = g
	return nil
}

// DeleteAgentGrants removes the agent's grants, on one target or on all.
func (m *Memstore) DeleteAgentGrants(_ context.Context, targetID int64, agent string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, g := range m.grants {
		if g.SubjectType == store.GrantSubjectAgent && g.Subject == agent && (targetID == 0 || g.TargetID == targetID) {
			delete(m.grants, id)
			n++
		}
	}
	if n == 0 && targetID > 0 {
		return 0, store.ErrNotFound
	}
	return n, nil
}

// ListAgentGrants returns the agents' grants, of one target or of all.
func (m *Memstore) ListAgentGrants(_ context.Context, targetID int64) ([]store.TargetGrant, error) {
	return listRows(m, m.grants, func(g store.TargetGrant) int64 { return g.ID },
		func(g store.TargetGrant) bool {
			return g.SubjectType == store.GrantSubjectAgent && (targetID == 0 || g.TargetID == targetID)
		}), nil
}

// DeleteAgentGrant removes an agent's grant by id.
func (m *Memstore) DeleteAgentGrant(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.grants[id]; !ok || g.SubjectType != store.GrantSubjectAgent {
		return store.ErrNotFound
	}
	delete(m.grants, id)
	return nil
}
