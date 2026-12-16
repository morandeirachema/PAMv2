package memstore

import (
	"context"
	"sort"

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
