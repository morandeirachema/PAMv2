package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// ReplaceSSHKeyScan stores a target's scan and keys in place of the old.
func (m *Memstore) ReplaceSSHKeyScan(_ context.Context, scan store.SSHKeyScan, keys []store.DiscoveredSSHKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[scan.TargetID]
	if !ok {
		return store.ErrNotFound
	}
	scan.Target = t.Name
	scan.ScannedAt = scan.ScannedAt.UTC()
	scan.Unreadable = append([]string{}, scan.Unreadable...)
	m.sshKeyScans[scan.TargetID] = scan
	for id, k := range m.sshKeys {
		if k.TargetID == scan.TargetID {
			delete(m.sshKeys, id)
		}
	}
	for _, k := range keys {
		k.ID, k.TargetID = m.id(), scan.TargetID
		m.sshKeys[k.ID] = k
	}
	return nil
}

// ListSSHKeyScans returns every target's latest scan, by target id.
func (m *Memstore) ListSSHKeyScans(_ context.Context) ([]store.SSHKeyScan, error) {
	return listRows(m, m.sshKeyScans, func(s store.SSHKeyScan) int64 { return s.TargetID }, nil), nil
}

// ListDiscoveredSSHKeys returns one target's keys, or all, by target then id.
func (m *Memstore) ListDiscoveredSSHKeys(_ context.Context, targetID int64) ([]store.DiscoveredSSHKey, error) {
	out := listRows(m, m.sshKeys, func(k store.DiscoveredSSHKey) int64 { return k.ID },
		func(k store.DiscoveredSSHKey) bool { return targetID <= 0 || k.TargetID == targetID })
	sort.SliceStable(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out, nil
}

// CreateSSHKeyRemoval inserts a pending removal.
func (m *Memstore) CreateSSHKeyRemoval(_ context.Context, r *store.SSHKeyRemoval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[r.TargetID]
	if !ok {
		return store.ErrNotFound
	}
	for _, o := range m.sshKeyRemovals {
		if o.TargetID == r.TargetID && o.Account == r.Account && o.File == r.File && o.Fingerprint == r.Fingerprint &&
			(o.State == store.SSHKeyRemovalPending || o.State == store.SSHKeyRemovalApproved) {
			return store.ErrConflict
		}
	}
	r.ID, r.Target, r.State = m.id(), t.Name, store.SSHKeyRemovalPending
	r.RequestedAt = time.Now().UTC()
	r.DecidedBy, r.DecidedAt, r.Result, r.FinishedAt = "", nil, "", nil
	m.sshKeyRemovals[r.ID] = *r
	return nil
}

// GetSSHKeyRemoval returns one removal.
func (m *Memstore) GetSSHKeyRemoval(_ context.Context, id int64) (*store.SSHKeyRemoval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.sshKeyRemovals[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &r, nil
}

// ListSSHKeyRemovals returns every removal, newest first.
func (m *Memstore) ListSSHKeyRemovals(_ context.Context) ([]store.SSHKeyRemoval, error) {
	out := listRows(m, m.sshKeyRemovals, func(r store.SSHKeyRemoval) int64 { return r.ID }, nil)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// DecideSSHKeyRemoval approves or refuses a pending removal.
func (m *Memstore) DecideSSHKeyRemoval(_ context.Context, id int64, decider string, approve bool, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.sshKeyRemovals[id]
	if !ok {
		return store.ErrNotFound
	}
	if r.State != store.SSHKeyRemovalPending {
		return store.ErrConflict
	}
	at := now.UTC()
	r.DecidedBy, r.DecidedAt, r.State = decider, &at, store.SSHKeyRemovalRefused
	if approve {
		r.State = store.SSHKeyRemovalApproved
	}
	m.sshKeyRemovals[id] = r
	return nil
}

// FinishSSHKeyRemoval records what an approved removal did.
func (m *Memstore) FinishSSHKeyRemoval(_ context.Context, id int64, state, result string, now time.Time) error {
	if state != store.SSHKeyRemovalRemoved && state != store.SSHKeyRemovalFailed {
		return store.ErrConflict
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.sshKeyRemovals[id]
	if !ok {
		return store.ErrNotFound
	}
	if r.State != store.SSHKeyRemovalApproved {
		return store.ErrConflict
	}
	at := now.UTC()
	r.State, r.Result, r.FinishedAt = state, result, &at
	m.sshKeyRemovals[id] = r
	return nil
}
