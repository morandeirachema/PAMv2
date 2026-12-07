package memstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- user subjects (Phase 50) ---

func (m *Memstore) BindUserSubject(_ context.Context, b *store.UserSubject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[b.UserID]; !ok {
		return store.ErrNotFound
	}
	for _, e := range m.subjects {
		if e.Issuer == b.Issuer && e.Subject == b.Subject {
			return store.ErrConflict
		}
	}
	b.ID, b.CreatedAt = m.id(), time.Now().UTC()
	m.subjects[b.ID] = cloneSubject(*b)
	return nil
}

func cloneSubject(b store.UserSubject) store.UserSubject {
	if b.ProvenAt != nil {
		t := *b.ProvenAt
		b.ProvenAt = &t
	}
	return b
}

func (m *Memstore) UnbindUserSubject(_ context.Context, userID, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.subjects[id]; !ok || b.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.subjects, id)
	return nil
}

// SignedInAs finds no one: the in-memory store holds no record of the
// server's sign-ins.
func (m *Memstore) SignedInAs(context.Context, string, string) (string, error) {
	return "", store.ErrNotFound
}

func (m *Memstore) UserBySubject(_ context.Context, issuer, subject string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.subjects {
		if b.Issuer == issuer && b.Subject == subject {
			u, ok := m.users[b.UserID]
			if !ok {
				return nil, store.ErrNotFound
			}
			c := cloneUser(u)
			return &c, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListUserSubjects(_ context.Context) ([]store.UserSubject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := sortedByID(m.subjects, func(b store.UserSubject) int64 { return b.ID })
	for i := range out {
		out[i] = cloneSubject(out[i])
	}
	return out, nil
}

// --- proofs (Phase 52) ---

func (m *Memstore) ProveUserSubject(_ context.Context, userID int64, issuer, subject, by string, at time.Time) (store.Proof, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return store.Proof{}, store.ErrNotFound
	}
	at = at.UTC()
	for id, b := range m.subjects {
		if b.Issuer != issuer || b.Subject != subject {
			continue
		}
		prev := cloneSubject(b)
		switch {
		case b.UserID == userID:
			outcome := store.ProofUpgraded
			if b.ProvenAt != nil {
				outcome = store.ProofAgain
			}
			b.ProvenAt = &at
			m.subjects[id] = b
			return store.Proof{Binding: cloneSubject(b), Prev: &prev, Outcome: outcome}, nil
		case b.ProvenAt != nil:
			return store.Proof{}, store.ErrConflict
		}
		delete(m.subjects, id)
		nb := store.UserSubject{ID: m.id(), UserID: userID, Issuer: issuer, Subject: subject, CreatedBy: by, CreatedAt: at, ProvenAt: &at}
		m.subjects[nb.ID] = nb
		return store.Proof{Binding: cloneSubject(nb), Prev: &prev, Outcome: store.ProofReplaced}, nil
	}
	nb := store.UserSubject{ID: m.id(), UserID: userID, Issuer: issuer, Subject: subject, CreatedBy: by, CreatedAt: at, ProvenAt: &at}
	m.subjects[nb.ID] = nb
	return store.Proof{Binding: cloneSubject(nb), Outcome: store.ProofCreated}, nil
}

func (m *Memstore) RestoreUserSubject(_ context.Context, p store.Proof) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.subjects[p.Binding.ID]
	if !ok || cur.UserID != p.Binding.UserID {
		return store.ErrNotFound
	}
	delete(m.subjects, p.Binding.ID)
	if p.Prev != nil {
		if _, user := m.users[p.Prev.UserID]; !user {
			return store.ErrNotFound
		}
		m.subjects[p.Prev.ID] = cloneSubject(*p.Prev)
	}
	return nil
}

func (m *Memstore) ProvenAt(_ context.Context, username, issuer string) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var last time.Time
	for _, b := range m.subjects {
		u, ok := m.users[b.UserID]
		if !ok || u.Username != username || b.Issuer != issuer || b.ProvenAt == nil {
			continue
		}
		if b.ProvenAt.After(last) {
			last = *b.ProvenAt
		}
	}
	if last.IsZero() {
		return time.Time{}, store.ErrNotFound
	}
	return last, nil
}

// --- sign-in states (Phase 52) ---

func (m *Memstore) CreateSignInState(_ context.Context, s *store.SignInState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[s.UserID]; !ok {
		return store.ErrNotFound
	}
	if _, dup := m.signins[s.StateHash]; dup {
		return store.ErrConflict
	}
	s.CreatedAt = time.Now().UTC()
	c := *s
	c.UsedAt = nil
	m.signins[s.StateHash] = c
	return nil
}

func (m *Memstore) ConsumeSignInState(_ context.Context, stateHash string, now time.Time) (*store.SignInState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.signins[stateHash]
	if !ok || s.UsedAt != nil || !now.Before(s.ExpiresAt) {
		return nil, store.ErrNotFound
	}
	used := now.UTC()
	s.UsedAt = &used
	m.signins[stateHash] = s
	c := s
	u := used
	c.UsedAt = &u
	return &c, nil
}

func (m *Memstore) SweepSignInStates(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for h, s := range m.signins {
		if !now.Before(s.ExpiresAt) {
			delete(m.signins, h)
			n++
		}
	}
	return n, nil
}
