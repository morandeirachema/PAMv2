package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// --- pending OAuth logins (Phase 48) ---

func (m *Memstore) CreateOAuthLogin(_ context.Context, l *store.OAuthLogin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.creds[l.CredentialID]; !ok && !m.elsewhere {
		return store.ErrNotFound
	}
	if _, ok := m.logins[l.StateHash]; ok {
		return store.ErrConflict
	}
	l.CreatedAt = time.Now().UTC()
	cp := *l
	cp.ExpiresAt, cp.UsedAt = cp.ExpiresAt.UTC(), nil
	m.logins[l.StateHash] = cp
	return nil
}

// ConsumeOAuthLogin spends a login that is known, unexpired and unused;
// anything else is ErrNotFound, whatever the reason.
func (m *Memstore) ConsumeOAuthLogin(_ context.Context, stateHash string, now time.Time) (*store.OAuthLogin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.logins[stateHash]
	if !ok || !now.Before(l.ExpiresAt) || l.UsedAt != nil {
		return nil, store.ErrNotFound
	}
	used := now.UTC()
	l.UsedAt = &used
	m.logins[stateHash] = l
	out := l
	u := used
	out.UsedAt = &u
	return &out, nil
}

func (m *Memstore) ConnectCredential(_ context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return store.ErrNotFound
	}
	if c.SecretEnc != oldEnc || c.ConnectedAt != nil {
		return store.ErrConflict
	}
	at = at.UTC()
	c.SecretEnc, c.Scope, c.ConnectedAt = newEnc, scope, &at
	m.creds[id] = c
	return nil
}

func (m *Memstore) SetScopeChallenge(_ context.Context, id int64, scope string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok || c.Kind != store.CredOAuthLogin {
		return store.ErrNotFound
	}
	c.ScopeChallenge = scope
	m.creds[id] = c
	return nil
}

func (m *Memstore) SweepOAuthLogins(_ context.Context, now time.Time) ([]store.OAuthLogin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var gone []store.OAuthLogin
	for h, l := range m.logins {
		if !now.Before(l.ExpiresAt) {
			gone = append(gone, l)
			delete(m.logins, h)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].StateHash < gone[j].StateHash })
	return gone, nil
}

// dropLoginsOf removes the pending logins of a credential that is going, as
// the foreign key does in pgstore. The caller holds the lock.
func (m *Memstore) dropLoginsOf(credID int64) {
	for h, l := range m.logins {
		if l.CredentialID == credID {
			delete(m.logins, h)
		}
	}
}
