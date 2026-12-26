package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// Shared accounts (PAMv2's Phase 18).

// withAccountLocked is c with its account's envelope when it is an attachment.
// The caller holds m.mu.
func (m *Memstore) withAccountLocked(c store.Credential) store.Credential {
	if c.SharedAccountID != nil {
		id := *c.SharedAccountID
		c.SharedAccountID = &id
		c.SecretEnc, c.RestoredAt = m.sharedAccounts[id].SecretEnc, m.sharedAccounts[id].RestoredAt
	}
	c.RestoredAt = cloneTimePtr(c.RestoredAt)
	return c
}

// CreateSharedAccount inserts an account with no secret yet.
func (m *Memstore) CreateSharedAccount(_ context.Context, a *store.SharedAccount) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.sharedAccounts {
		if x.Name == a.Name {
			return store.ErrConflict
		}
	}
	if a.SecretType == "" {
		a.SecretType = store.SecretTypePassword
	}
	if a.HomeTargetID != nil {
		if _, ok := m.targets[*a.HomeTargetID]; !ok {
			return store.ErrNotFound
		}
		h := *a.HomeTargetID
		a.HomeTargetID = &h
	}
	a.ID, a.CreatedAt, a.SecretEnc = m.id(), time.Now().UTC(), ""
	m.sharedAccounts[a.ID] = *a
	return nil
}

// SetSharedAccountSecret sets an account's envelope.
func (m *Memstore) SetSharedAccountSecret(_ context.Context, id int64, secretEnc string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.sharedAccounts[id]
	if !ok {
		return store.ErrNotFound
	}
	a.SecretEnc = secretEnc
	m.sharedAccounts[id] = a
	return nil
}

// attachedLocked counts the targets holding an account. The caller holds m.mu.
func (m *Memstore) attachedLocked(id int64) int {
	n := 0
	for _, c := range m.creds {
		if c.SharedAccountID != nil && *c.SharedAccountID == id {
			n++
		}
	}
	return n
}

// GetSharedAccount returns an account with its envelope.
func (m *Memstore) GetSharedAccount(_ context.Context, id int64) (*store.SharedAccount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.sharedAccounts[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	a.RotatedAt, a.HomeTargetID = cloneTimePtr(a.RotatedAt), cloneID(a.HomeTargetID)
	a.Attached = m.attachedLocked(id)
	return &a, nil
}

// ListSharedAccounts returns every account without its envelope.
func (m *Memstore) ListSharedAccounts(_ context.Context) ([]store.SharedAccount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.SharedAccount, 0, len(m.sharedAccounts))
	for _, a := range m.sharedAccounts {
		a.SecretEnc, a.RotatedAt, a.Attached = "", cloneTimePtr(a.RotatedAt), m.attachedLocked(a.ID)
		a.HomeTargetID = cloneID(a.HomeTargetID)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// DeleteSharedAccount removes an account no target holds.
func (m *Memstore) DeleteSharedAccount(ctx context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sharedAccounts[id]; !ok {
		return store.ErrNotFound
	}
	if m.attachedLocked(id) > 0 {
		return store.ErrConflict
	}
	if k := store.KeepOf(ctx); k != nil {
		m.keepSharedAccountLocked(k, id)
	}
	delete(m.sharedAccounts, id)
	return nil
}

// AttachSharedAccount attaches an account to a target as a credential there.
func (m *Memstore) AttachSharedAccount(_ context.Context, accountID, targetID int64) (*store.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.sharedAccounts[accountID]
	if !ok {
		return nil, store.ErrNotFound
	}
	if _, ok := m.targets[targetID]; !ok {
		return nil, store.ErrNotFound
	}
	for _, c := range m.creds {
		if c.TargetID == targetID && c.SharedAccountID != nil && *c.SharedAccountID == accountID {
			return nil, store.ErrConflict
		}
	}
	id := a.ID
	c := store.Credential{ID: m.id(), TargetID: targetID, Username: a.Username, SecretType: a.SecretType, SharedAccountID: &id, CreatedAt: time.Now().UTC()}
	m.creds[c.ID] = c
	c = m.withAccountLocked(c)
	return &c, nil
}

// AdoptCredential makes an existing credential an attachment of an account.
func (m *Memstore) AdoptCredential(_ context.Context, accountID, credentialID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sharedAccounts[accountID]; !ok {
		return store.ErrNotFound
	}
	c, ok := m.creds[credentialID]
	if !ok {
		return store.ErrNotFound
	}
	if c.SharedAccountID != nil {
		return store.ErrConflict
	}
	for _, x := range m.creds {
		if x.TargetID == c.TargetID && x.SharedAccountID != nil && *x.SharedAccountID == accountID {
			return store.ErrConflict
		}
	}
	id := accountID
	c.SharedAccountID, c.SecretEnc = &id, ""
	c.DoubleLockHolder, c.DoubleLockVerifier, c.DoubleLockEnc = "", "", ""
	m.creds[credentialID] = c
	return nil
}

// cloneID copies an optional id, so a caller cannot change the stored one.
func cloneID(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
