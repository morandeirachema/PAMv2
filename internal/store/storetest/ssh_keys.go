package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// sshKeyContract is PAMv2's Phase 28 in the store: a target's scan and its
// keys replace the ones before in one step, read back as written; a target
// that is gone takes them with it; and a scan of a target that is not there
// is ErrNotFound.
func sshKeyContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	mk := func(name string) *store.Target {
		t.Helper()
		tg := &store.Target{Name: name, Host: "10.8.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatalf("CreateTarget: %v", err)
		}
		return tg
	}
	a, b := mk("sk-db-01"), mk("sk-web-01")
	defer func() {
		for _, tg := range []*store.Target{a, b} {
			_ = st.DeleteTarget(ctx, tg.ID)
		}
	}()
	at := time.Now().UTC().Truncate(time.Second)
	first := []store.DiscoveredSSHKey{
		{Account: "root", Privileged: true, File: "/root/.ssh/authorized_keys", Fingerprint: "SHA256:aaa", KeyType: "ssh-ed25519", Bits: 256, Comment: "ops"},
		{Account: "deploy", File: "/home/deploy/.ssh/authorized_keys", Fingerprint: "SHA256:bbb", KeyType: "ssh-rsa", Bits: 3072,
			Options: `from="10.0.0.0/8"`, From: true, Managed: "credential:7"},
	}
	if err := st.ReplaceSSHKeyScan(ctx, store.SSHKeyScan{TargetID: a.ID, ScannedAt: at, CredentialID: 7, Unreadable: []string{"alice /home/alice/.ssh/authorized_keys"}, Partial: true, BadLines: 2}, first); err != nil {
		t.Fatalf("ReplaceSSHKeyScan: %v", err)
	}
	if err := st.ReplaceSSHKeyScan(ctx, store.SSHKeyScan{TargetID: b.ID, ScannedAt: at, CredentialID: 9}, first[:1]); err != nil {
		t.Fatalf("ReplaceSSHKeyScan b: %v", err)
	}
	scans, err := st.ListSSHKeyScans(ctx)
	if err != nil || len(scans) != 2 {
		t.Fatalf("ListSSHKeyScans: %+v %v", scans, err)
	}
	if s := scans[0]; s.TargetID != a.ID || s.Target != "sk-db-01" || !s.ScannedAt.Equal(at) || s.CredentialID != 7 || len(s.Unreadable) != 1 || !s.Partial || s.BadLines != 2 {
		t.Fatalf("the first scan: %+v", s)
	}
	if s := scans[1]; len(s.Unreadable) != 0 || s.Partial {
		t.Fatalf("the second scan: %+v", s)
	}
	keys, err := st.ListDiscoveredSSHKeys(ctx, a.ID)
	if err != nil || len(keys) != 2 {
		t.Fatalf("ListDiscoveredSSHKeys(a): %+v %v", keys, err)
	}
	if k := keys[1]; k.TargetID != a.ID || k.Account != "deploy" || k.KeyType != "ssh-rsa" || k.Bits != 3072 || !k.From || k.Command || k.Managed != "credential:7" || k.Options != `from="10.0.0.0/8"` {
		t.Fatalf("a key as read back: %+v", k)
	}
	if k := keys[0]; !k.Privileged || k.Comment != "ops" || k.ID == 0 {
		t.Fatalf("root's key: %+v", k)
	}
	if all, _ := st.ListDiscoveredSSHKeys(ctx, 0); len(all) != 3 || all[0].TargetID != a.ID || all[2].TargetID != b.ID {
		t.Fatalf("every target's keys: %+v", all)
	}
	// A second scan replaces the first: one key, no unreadable file.
	if err := st.ReplaceSSHKeyScan(ctx, store.SSHKeyScan{TargetID: a.ID, ScannedAt: at.Add(time.Hour), CredentialID: 7}, first[1:]); err != nil {
		t.Fatal(err)
	}
	if keys, _ := st.ListDiscoveredSSHKeys(ctx, a.ID); len(keys) != 1 || keys[0].Fingerprint != "SHA256:bbb" {
		t.Fatalf("after a second scan: %+v", keys)
	}
	if scans, _ := st.ListSSHKeyScans(ctx); len(scans[0].Unreadable) != 0 || scans[0].Partial || !scans[0].ScannedAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("the replaced scan: %+v", scans[0])
	}
	if err := st.ReplaceSSHKeyScan(ctx, store.SSHKeyScan{TargetID: 999999, ScannedAt: at}, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a scan of a target that is not there: want ErrNotFound, got %v", err)
	}
	// The target goes, and its scan and keys with it.
	if err := st.DeleteTarget(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if keys, _ := st.ListDiscoveredSSHKeys(ctx, 0); len(keys) != 1 || keys[0].TargetID != b.ID {
		t.Fatalf("after the target went: %+v", keys)
	}
	if scans, _ := st.ListSSHKeyScans(ctx); len(scans) != 1 {
		t.Fatalf("scans after the target went: %+v", scans)
	}
}

// sshKeyRemovalContract is PAMv2's Phase 35 in the store: a removal is
// pending when made, one key from one file is open once, a decision takes
// effect once, only an approved removal finishes, and a target that is gone
// takes its removals with it.
func sshKeyRemovalContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	tg := &store.Target{Name: "skr-db-01", Host: "10.8.0.2", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	gone := false
	defer func() {
		if !gone {
			_ = st.DeleteTarget(ctx, tg.ID)
		}
	}()
	mk := func(fp string) (*store.SSHKeyRemoval, error) {
		r := &store.SSHKeyRemoval{TargetID: tg.ID, Account: "root", File: "/root/.ssh/authorized_keys", Fingerprint: fp, Reason: "left by a contractor", RequestedBy: "alice"}
		return r, st.CreateSSHKeyRemoval(ctx, r)
	}
	a, err := mk("SHA256:aaa")
	if err != nil {
		t.Fatalf("CreateSSHKeyRemoval: %v", err)
	}
	if a.ID == 0 || a.Target != "skr-db-01" || a.State != store.SSHKeyRemovalPending || a.RequestedAt.IsZero() {
		t.Fatalf("a new removal: %+v", a)
	}
	if _, err := mk("SHA256:aaa"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second open removal of one key: %v, want ErrConflict", err)
	}
	if err := st.CreateSSHKeyRemoval(ctx, &store.SSHKeyRemoval{TargetID: tg.ID + 100000, Account: "root", File: "/f", Fingerprint: "SHA256:x", RequestedBy: "alice"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a removal on no target: %v, want ErrNotFound", err)
	}
	b, err := mk("SHA256:bbb")
	if err != nil {
		t.Fatalf("a second key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.FinishSSHKeyRemoval(ctx, a.ID, store.SSHKeyRemovalRemoved, "early", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("finishing a pending removal: %v, want ErrConflict", err)
	}
	if err := st.DecideSSHKeyRemoval(ctx, a.ID, "bob", true, now); err != nil {
		t.Fatalf("DecideSSHKeyRemoval: %v", err)
	}
	if err := st.DecideSSHKeyRemoval(ctx, a.ID, "carol", false, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second decision: %v, want ErrConflict", err)
	}
	if _, err := mk("SHA256:aaa"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a removal of a key whose removal is approved: %v, want ErrConflict", err)
	}
	if err := st.DecideSSHKeyRemoval(ctx, 9999999, "bob", true, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deciding no removal: %v, want ErrNotFound", err)
	}
	if err := st.FinishSSHKeyRemoval(ctx, a.ID, store.SSHKeyRemovalRemoved, "removed:1 line", now); err != nil {
		t.Fatalf("FinishSSHKeyRemoval: %v", err)
	}
	if err := st.FinishSSHKeyRemoval(ctx, a.ID, store.SSHKeyRemovalFailed, "again", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("finishing twice: %v, want ErrConflict", err)
	}
	if err := st.DecideSSHKeyRemoval(ctx, b.ID, "bob", false, now); err != nil {
		t.Fatalf("refusing: %v", err)
	}
	if err := st.FinishSSHKeyRemoval(ctx, b.ID, store.SSHKeyRemovalRemoved, "", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("finishing a refused removal: %v, want ErrConflict", err)
	}
	got, err := st.GetSSHKeyRemoval(ctx, a.ID)
	if err != nil {
		t.Fatalf("GetSSHKeyRemoval: %v", err)
	}
	if got.State != store.SSHKeyRemovalRemoved || got.DecidedBy != "bob" || got.DecidedAt == nil || !got.DecidedAt.Equal(now) ||
		got.Result != "removed:1 line" || got.FinishedAt == nil || got.Reason != "left by a contractor" || got.RequestedBy != "alice" || got.Target != "skr-db-01" {
		t.Fatalf("the removal read back: %+v", got)
	}
	if _, err := mk("SHA256:aaa"); err != nil {
		t.Fatalf("a new removal once the last is finished: %v", err)
	}
	list, err := st.ListSSHKeyRemovals(ctx)
	if err != nil {
		t.Fatalf("ListSSHKeyRemovals: %v", err)
	}
	var mine []store.SSHKeyRemoval
	for _, r := range list {
		if r.TargetID == tg.ID {
			mine = append(mine, r)
		}
	}
	if len(mine) != 3 || mine[0].ID <= mine[1].ID || mine[1].ID <= mine[2].ID || mine[1].State != store.SSHKeyRemovalRefused {
		t.Fatalf("the removals, newest first: %+v", mine)
	}
	if err := st.DeleteTarget(ctx, tg.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	gone = true
	if _, err := st.GetSSHKeyRemoval(ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a removal of a target that is gone: %v, want ErrNotFound", err)
	}
}
