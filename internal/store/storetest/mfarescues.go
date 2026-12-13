package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// mfaRescueContract holds both backends to one behavior for rescue codes
// (PAMv2's Phase 12): one for a person who exists; a waiting one approved
// once; spent once, by its person, while unexpired, and never while waiting.
func mfaRescueContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := itoa(time.Now().UnixNano())
	who := &store.User{Username: "rescue-" + stamp, Role: "user", Active: true, TokenHash: "rescue-user-" + stamp}
	if err := st.CreateUser(ctx, who); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// A directory's person has a second factor and no row: rescued by name.
	if err := st.CreateMFARescue(ctx, &store.MFARescue{Username: "directory-" + stamp, RequestedBy: "ann", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("a rescue for a person with no row: %v", err)
	}
	// Four-eyes: waiting, no code.
	waiting := &store.MFARescue{Username: who.Username, RequestedBy: "ann", ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateMFARescue(ctx, waiting); err != nil || waiting.ID == 0 {
		t.Fatalf("CreateMFARescue: %+v %v", waiting, err)
	}
	if ok, err := st.ConsumeMFARescue(ctx, who.Username, "", now); err != nil || ok {
		t.Fatalf("a waiting rescue was spent: %v %v", ok, err)
	}
	if err := st.ApproveMFARescue(ctx, waiting.ID, "bob", "rescue-code-"+stamp, now); err != nil {
		t.Fatalf("ApproveMFARescue: %v", err)
	}
	if err := st.ApproveMFARescue(ctx, waiting.ID, "cy", "rescue-again-"+stamp, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approved twice: %v", err)
	}
	if err := st.ApproveMFARescue(ctx, 99999999, "cy", "x", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("approving no rescue: %v", err)
	}
	if ok, err := st.ConsumeMFARescue(ctx, "someone-else", "rescue-code-"+stamp, now); err != nil || ok {
		t.Fatalf("another person spent it: %v %v", ok, err)
	}
	if ok, err := st.ConsumeMFARescue(ctx, who.Username, "rescue-code-"+stamp, now); err != nil || !ok {
		t.Fatalf("its person spent it: %v %v", ok, err)
	}
	if ok, _ := st.ConsumeMFARescue(ctx, who.Username, "rescue-code-"+stamp, now); ok {
		t.Fatal("a rescue was spent twice")
	}
	// Issued at once (no four-eyes), and expired.
	late := &store.MFARescue{Username: who.Username, CodeHash: "rescue-late-" + stamp, RequestedBy: "ann", ApprovedBy: "ann", ExpiresAt: now.Add(time.Minute)}
	if err := st.CreateMFARescue(ctx, late); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.ConsumeMFARescue(ctx, who.Username, late.CodeHash, now.Add(2*time.Minute)); ok {
		t.Fatal("an expired rescue was spent")
	}
	list, err := st.ListMFARescues(ctx)
	if err != nil || len(list) < 2 || list[0].ID < list[len(list)-1].ID {
		t.Fatalf("ListMFARescues (newest first): %+v %v", list, err)
	}
	for _, r := range list {
		if r.ID == waiting.ID && (r.UsedAt == nil || r.ApprovedBy != "bob") {
			t.Fatalf("the spent rescue reads %+v", r)
		}
	}
}

// mfaRememberContract: a remembered browser is its person's alone, until it
// expires, and only for a person who exists.
func mfaRememberContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := itoa(time.Now().UnixNano())
	who := &store.User{Username: "remember-" + stamp, Role: "user", Active: true, TokenHash: "remember-user-" + stamp}
	if err := st.CreateUser(ctx, who); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// A directory's person has no row, and their browser is remembered too.
	if err := st.RememberMFA(ctx, "directory-"+stamp, "rm-dir-"+stamp, now.Add(time.Hour)); err != nil {
		t.Fatalf("remembering a browser of a person with no row: %v", err)
	}
	if ok, err := st.MFARemembered(ctx, "directory-"+stamp, "rm-dir-"+stamp, now); err != nil || !ok {
		t.Fatalf("their remembered browser: %v %v", ok, err)
	}
	if err := st.RememberMFA(ctx, who.Username, "rm-"+stamp, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberMFA(ctx, who.Username, "rm-"+stamp, now.Add(time.Hour)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("the same token twice: %v", err)
	}
	for _, c := range []struct {
		user, hash string
		at         time.Time
		want       bool
	}{
		{who.Username, "rm-" + stamp, now, true},
		{"someone-else", "rm-" + stamp, now, false},
		{who.Username, "rm-other", now, false},
		{who.Username, "rm-" + stamp, now.Add(2 * time.Hour), false},
	} {
		if got, err := st.MFARemembered(ctx, c.user, c.hash, c.at); err != nil || got != c.want {
			t.Fatalf("MFARemembered(%s, %s, %v) = %v %v, want %v", c.user, c.hash, c.at, got, err, c.want)
		}
	}
	// Forgotten together when the factor changes or the sign-ins are revoked,
	// and swept once past their window (audit of 2026-12-10).
	if err := st.RememberMFA(ctx, "forget-"+stamp, "rm-f1-"+stamp, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberMFA(ctx, "forget-"+stamp, "rm-f2-"+stamp, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := st.ForgetMFA(ctx, "forget-"+stamp); err != nil || n != 2 {
		t.Fatalf("ForgetMFA: %d %v", n, err)
	}
	if ok, _ := st.MFARemembered(ctx, "forget-"+stamp, "rm-f1-"+stamp, now); ok {
		t.Fatal("a forgotten browser is still remembered")
	}
	if err := st.RememberMFA(ctx, "sweep-"+stamp, "rm-s1-"+stamp, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberMFA(ctx, "sweep-"+stamp, "rm-s2-"+stamp, now.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := st.DeleteExpiredSignInState(ctx, now.Add(time.Hour), 30*24*time.Hour); err != nil || n < 1 {
		t.Fatalf("DeleteExpiredSignInState: %d %v", n, err)
	}
	if ok, _ := st.MFARemembered(ctx, "sweep-"+stamp, "rm-s2-"+stamp, now.Add(time.Hour)); !ok {
		t.Fatal("the sweep took a browser still inside its window")
	}
	if n, _ := st.ForgetMFA(ctx, "sweep-"+stamp); n != 1 {
		t.Fatalf("the sweep left %d of the person's browsers, want the 1 inside its window", n)
	}
}

// sshLoginKeyContract: a key is its owner's, unique by fingerprint across
// everyone, found by it, listed and deleted by its owner only, and gone with
// its owner.
func sshLoginKeyContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := itoa(time.Now().UnixNano())
	who := &store.User{Username: "keys-" + stamp, Role: "user", Active: true, TokenHash: "keys-user-" + stamp}
	if err := st.CreateUser(ctx, who); err != nil {
		t.Fatal(err)
	}
	k := &store.SSHLoginKey{Username: who.Username, Name: "laptop", Fingerprint: "SHA256:fp-" + stamp, PublicKey: "ssh-ed25519 AAAA… laptop"}
	if err := st.CreateSSHLoginKey(ctx, k); err != nil || k.ID == 0 {
		t.Fatalf("CreateSSHLoginKey: %+v %v", k, err)
	}
	if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: who.Username, Name: "other", Fingerprint: k.Fingerprint, PublicKey: "x"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a fingerprint twice: %v", err)
	}
	if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: "nobody-" + stamp, Name: "n", Fingerprint: "SHA256:none-" + stamp, PublicKey: "x"}); err == nil {
		t.Fatal("a key for nobody")
	}
	if got, err := st.GetSSHLoginKeyByFingerprint(ctx, k.Fingerprint); err != nil || got.Username != who.Username || got.ID != k.ID {
		t.Fatalf("GetSSHLoginKeyByFingerprint: %+v %v", got, err)
	}
	if keys, err := st.ListSSHLoginKeys(ctx, who.Username); err != nil || len(keys) != 1 || keys[0].ExpiresAt != nil {
		t.Fatalf("ListSSHLoginKeys: %+v %v", keys, err)
	}
	// A key's expiry (PAMv2's Phase 14, finding EE) is kept and read back by
	// both reads, to the second; a key without one has none.
	until := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	boxed := &store.SSHLoginKey{Username: who.Username, Name: "boxed", Fingerprint: "SHA256:boxed-" + stamp, PublicKey: "ssh-ed25519 AAAA… boxed", ExpiresAt: &until}
	if err := st.CreateSSHLoginKey(ctx, boxed); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetSSHLoginKeyByFingerprint(ctx, boxed.Fingerprint); err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(until) || got.Expired(time.Now()) || !got.Expired(until) {
		t.Fatalf("a key's expiry: %+v %v", got, err)
	}
	if keys, err := st.ListSSHLoginKeys(ctx, who.Username); err != nil || len(keys) != 2 || keys[1].ExpiresAt == nil || !keys[1].ExpiresAt.Equal(until) {
		t.Fatalf("a key's expiry, listed: %+v %v", keys, err)
	}
	if err := st.DeleteSSHLoginKey(ctx, boxed.ID, who.Username); err != nil {
		t.Fatal(err)
	}
	// Everyone's, for an administrator (audit of 2026-12-10).
	if all, err := st.ListSSHLoginKeys(ctx, ""); err != nil || !slices.ContainsFunc(all, func(k store.SSHLoginKey) bool { return k.Username == who.Username }) {
		t.Fatalf("ListSSHLoginKeys of everyone: %+v %v", all, err)
	}
	if err := st.DeleteSSHLoginKey(ctx, k.ID, "someone-else"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another person deleted it: %v", err)
	}
	second := &store.SSHLoginKey{Username: who.Username, Name: "yubikey", Fingerprint: "SHA256:sk-" + stamp, PublicKey: "sk-ssh-ed25519@openssh.com AAAA…"}
	if err := st.CreateSSHLoginKey(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSSHLoginKey(ctx, k.ID, who.Username); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteUser(ctx, who.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSSHLoginKeyByFingerprint(ctx, second.Fingerprint); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a deleted person's key: %v", err)
	}
}
