package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// noteRotationLocked writes the notices a rotation of c owes (PAMv2's Phase
// 26), under the lock the rotation holds: one for each subscription that
// covers the credential's target, and, for a shared account, the same for
// every target that attaches it.
func (m *Memstore) noteRotationLocked(ctx context.Context, c store.Credential, at time.Time) {
	if len(m.rotationSubs) == 0 || store.RotationUntold(ctx) {
		return
	}
	rotated := []store.Credential{c}
	account := ""
	if c.SharedAccountID != nil {
		account = m.sharedAccounts[*c.SharedAccountID].Name
		rotated = rotated[:0]
		for _, other := range m.creds {
			if other.SharedAccountID != nil && *other.SharedAccountID == *c.SharedAccountID {
				rotated = append(rotated, other)
			}
		}
		sort.Slice(rotated, func(i, j int) bool { return rotated[i].ID < rotated[j].ID })
	}
	subs := make([]store.RotationSubscription, 0, len(m.rotationSubs))
	for _, s := range m.rotationSubs {
		subs = append(subs, s)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].ID < subs[j].ID })
	now := time.Now().UTC()
	for _, cr := range rotated {
		t, ok := m.targets[cr.TargetID]
		if !ok {
			continue
		}
		for _, s := range subs {
			if !s.Covers(t.ID, t.Labels) {
				continue
			}
			n := store.RotationNotice{ID: m.id(), SubscriptionID: s.ID, CredentialID: cr.ID, TargetID: t.ID, Target: t.Name,
				Username: cr.Username, SharedAccount: account, RotatedAt: at, Cause: store.RotationCause(ctx), NextAttempt: now}
			m.rotationNotices[n.ID] = n
		}
	}
}

// CreateRotationSubscription inserts a subscription; ErrConflict when its
// name is taken, ErrNotFound when its target does not exist.
func (m *Memstore) CreateRotationSubscription(_ context.Context, s *store.RotationSubscription) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.rotationSubs {
		if e.Name == s.Name {
			return store.ErrConflict
		}
	}
	if s.TargetID != nil {
		if _, ok := m.targets[*s.TargetID]; !ok {
			return store.ErrNotFound
		}
	}
	s.ID = m.id()
	s.CreatedAt = time.Now().UTC()
	m.rotationSubs[s.ID] = *s
	return nil
}

// SetRotationSubscriptionSecret stores the sealed shared secret.
func (m *Memstore) SetRotationSubscriptionSecret(_ context.Context, id int64, secretEnc string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.rotationSubs[id]
	if !ok {
		return store.ErrNotFound
	}
	s.SecretEnc = secretEnc
	m.rotationSubs[id] = s
	return nil
}

// GetRotationSubscription returns one subscription, or ErrNotFound.
func (m *Memstore) GetRotationSubscription(_ context.Context, id int64) (*store.RotationSubscription, error) {
	return getRow(m, m.rotationSubs, id)
}

// ListRotationSubscriptions returns every subscription, by ID.
func (m *Memstore) ListRotationSubscriptions(_ context.Context) ([]store.RotationSubscription, error) {
	return listRows(m, m.rotationSubs, func(s store.RotationSubscription) int64 { return s.ID }, nil), nil
}

// DeleteRotationSubscription removes a subscription and its notices.
func (m *Memstore) DeleteRotationSubscription(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rotationSubs[id]; !ok {
		return store.ErrNotFound
	}
	m.deleteRotationSubscriptionLocked(id)
	return nil
}

func (m *Memstore) deleteRotationSubscriptionLocked(id int64) {
	delete(m.rotationSubs, id)
	for nid, n := range m.rotationNotices {
		if n.SubscriptionID == id {
			delete(m.rotationNotices, nid)
		}
	}
}

// ListRotationNotices returns the newest notices first.
func (m *Memstore) ListRotationNotices(_ context.Context, limit int) ([]store.RotationNotice, error) {
	out := listRows(m, m.rotationNotices, func(n store.RotationNotice) int64 { return n.ID }, nil)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// DueRotationNotices returns the open notices due at now, oldest first.
func (m *Memstore) DueRotationNotices(_ context.Context, now time.Time, limit int) ([]store.RotationNotice, error) {
	out := listRows(m, m.rotationNotices, func(n store.RotationNotice) int64 { return n.ID },
		func(n store.RotationNotice) bool {
			return n.DeliveredAt == nil && n.GaveUpAt == nil && !n.NextAttempt.After(now)
		})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SaveRotationNoticeAttempt records the outcome of a delivery attempt.
func (m *Memstore) SaveRotationNoticeAttempt(_ context.Context, n *store.RotationNotice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.rotationNotices[n.ID]
	if !ok {
		return store.ErrNotFound
	}
	cur.Attempts, cur.NextAttempt, cur.DeliveredAt, cur.GaveUpAt, cur.LastError = n.Attempts, n.NextAttempt.UTC(), n.DeliveredAt, n.GaveUpAt, n.LastError
	m.rotationNotices[n.ID] = cur
	return nil
}
