package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testSubjectProof (Phase 52): a proof binds a subject to the human who
// signed in as it, in one step and with what stood before kept so it can be
// undone exactly. Nobody bound: created. The same human's statement:
// upgraded. Proved again: again, at the new time. Another human's statement:
// replaced. Another human's proof: refused, and nothing changes. A missing
// user: not found. ProvenAt answers per human and issuer, and only for proven
// bindings.
func testSubjectProof(t *testing.T, st store.Store) {
	ctx := context.Background()
	dana := &store.User{Username: "dana", Role: "approver", TokenHash: "td"}
	erin := &store.User{Username: "erin", Role: "approver", TokenHash: "te"}
	must(t, st.CreateUser(ctx, dana))
	must(t, st.CreateUser(ctx, erin))
	const idp, other = "https://idp.example", "https://other.example"
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	find := func(issuer, sub string) *store.UserSubject {
		t.Helper()
		all, err := st.ListUserSubjects(ctx)
		must(t, err)
		for i := range all {
			if all[i].Issuer == issuer && all[i].Subject == sub {
				return &all[i]
			}
		}
		return nil
	}
	same := func(a, b *store.UserSubject) bool {
		if a == nil || b == nil {
			return a == b
		}
		if (a.ProvenAt == nil) != (b.ProvenAt == nil) || a.ProvenAt != nil && !a.ProvenAt.Equal(*b.ProvenAt) {
			return false
		}
		return a.ID == b.ID && a.UserID == b.UserID && a.Issuer == b.Issuer && a.Subject == b.Subject && a.CreatedBy == b.CreatedBy && a.CreatedAt.Equal(b.CreatedAt)
	}

	// Created, and undone.
	p, err := st.ProveUserSubject(ctx, dana.ID, idp, "00u-dana", "dana", t0)
	must(t, err)
	if p.Outcome != store.ProofCreated || p.Prev != nil || p.Binding.UserID != dana.ID || p.Binding.CreatedBy != "dana" || p.Binding.ProvenAt == nil || !p.Binding.ProvenAt.Equal(t0) || p.Binding.Made() != store.SubjectProven {
		t.Fatalf("created: %+v", p)
	}
	if got := find(idp, "00u-dana"); !same(got, &p.Binding) {
		t.Fatalf("listed %+v, proved %+v", got, p.Binding)
	}
	if at, err := st.ProvenAt(ctx, "dana", idp); err != nil || !at.Equal(t0) {
		t.Fatalf("proven at %v %v", at, err)
	}
	for _, miss := range [][2]string{{"erin", idp}, {"dana", other}, {"Dana", idp}} {
		if _, err := st.ProvenAt(ctx, miss[0], miss[1]); err != store.ErrNotFound {
			t.Fatalf("ProvenAt(%s, %s): %v", miss[0], miss[1], err)
		}
	}
	must(t, st.RestoreUserSubject(ctx, p))
	if got := find(idp, "00u-dana"); got != nil {
		t.Fatalf("an undone creation left %+v", got)
	}
	wantErr(t, st.RestoreUserSubject(ctx, p), store.ErrNotFound)

	// Upgraded from an administrator's statement, again later, and undone
	// back to each.
	stated := &store.UserSubject{UserID: dana.ID, Issuer: idp, Subject: "00u-dana", CreatedBy: "root"}
	must(t, st.BindUserSubject(ctx, stated))
	if stated.Made() != store.SubjectStated {
		t.Fatalf("a statement reads %s", stated.Made())
	}
	if _, err := st.ProvenAt(ctx, "dana", idp); err != store.ErrNotFound {
		t.Fatalf("a statement counts as a proof: %v", err)
	}
	before := find(idp, "00u-dana")
	up, err := st.ProveUserSubject(ctx, dana.ID, idp, "00u-dana", "dana", t0)
	must(t, err)
	if up.Outcome != store.ProofUpgraded || up.Binding.ID != stated.ID || up.Binding.CreatedBy != "root" || up.Binding.ProvenAt == nil || !same(up.Prev, before) {
		t.Fatalf("upgraded: %+v (before %+v)", up, before)
	}
	t1 := t0.Add(time.Minute)
	again, err := st.ProveUserSubject(ctx, dana.ID, idp, "00u-dana", "dana", t1)
	must(t, err)
	if again.Outcome != store.ProofAgain || !again.Binding.ProvenAt.Equal(t1) || !same(again.Prev, &up.Binding) {
		t.Fatalf("again: %+v", again)
	}
	if at, _ := st.ProvenAt(ctx, "dana", idp); !at.Equal(t1) {
		t.Fatalf("proven at %v after the second proof", at)
	}
	must(t, st.RestoreUserSubject(ctx, again))
	if got := find(idp, "00u-dana"); !same(got, &up.Binding) {
		t.Fatalf("undoing the second proof left %+v, want %+v", got, up.Binding)
	}
	must(t, st.RestoreUserSubject(ctx, up))
	if got := find(idp, "00u-dana"); !same(got, before) {
		t.Fatalf("undoing the upgrade left %+v, want %+v", got, before)
	}

	// Another human's statement gives way to a proof, and comes back when it
	// is undone, under its own id.
	erinsClaim := &store.UserSubject{UserID: erin.ID, Issuer: idp, Subject: "00u-real-erin", CreatedBy: "root"}
	must(t, st.BindUserSubject(ctx, erinsClaim))
	prevErin := find(idp, "00u-real-erin")
	rep, err := st.ProveUserSubject(ctx, dana.ID, idp, "00u-real-erin", "dana", t0)
	must(t, err)
	if rep.Outcome != store.ProofReplaced || rep.Binding.UserID != dana.ID || rep.Binding.ID == prevErin.ID || !same(rep.Prev, prevErin) {
		t.Fatalf("replaced: %+v", rep)
	}
	if u, err := st.UserBySubject(ctx, idp, "00u-real-erin"); err != nil || u.Username != "dana" {
		t.Fatalf("after the replacement the subject names %+v %v", u, err)
	}
	must(t, st.RestoreUserSubject(ctx, rep))
	if got := find(idp, "00u-real-erin"); !same(got, prevErin) {
		t.Fatalf("undoing the replacement left %+v, want %+v", got, prevErin)
	}

	// Another human's proof stands: refused, nothing changes.
	erinsProof, err := st.ProveUserSubject(ctx, erin.ID, idp, "00u-erin", "erin", t0)
	must(t, err)
	if _, err := st.ProveUserSubject(ctx, dana.ID, idp, "00u-erin", "dana", t1); err != store.ErrConflict {
		t.Fatalf("a proof over another human's proof: %v", err)
	}
	if got := find(idp, "00u-erin"); !same(got, &erinsProof.Binding) {
		t.Fatalf("a refused proof changed %+v", got)
	}
	// A statement over a proof is refused as over any binding.
	wantErr(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: dana.ID, Issuer: idp, Subject: "00u-erin", CreatedBy: "root"}), store.ErrConflict)
	// The same subject at another issuer is another person's to prove.
	if p, err := st.ProveUserSubject(ctx, dana.ID, other, "00u-erin", "dana", t0); err != nil || p.Outcome != store.ProofCreated {
		t.Fatalf("another issuer: %+v %v", p, err)
	}
	if _, err := st.ProveUserSubject(ctx, 987654, idp, "00u-nobody", "nobody", t0); err != store.ErrNotFound {
		t.Fatalf("a proof for a user that does not exist: %v", err)
	}
	// A deleted user's proofs go with them.
	must(t, st.DeleteUser(ctx, erin.ID))
	if _, err := st.ProvenAt(ctx, "erin", idp); err != store.ErrNotFound {
		t.Fatalf("a deleted user is still proven: %v", err)
	}
	if got := find(idp, "00u-erin"); got != nil {
		t.Fatalf("a deleted user's proof is still bound: %+v", got)
	}
}

// testSignInState (Phase 52): a pending sign-in is spent once, by exactly one
// caller, never after its expiry; unknown, expired and spent are one answer;
// the sweep returns what expired; a deleted user's sign-ins go with them.
func testSignInState(t *testing.T, st store.Store) {
	ctx := context.Background()
	dana := &store.User{Username: "dana", Role: "approver", TokenHash: "td"}
	must(t, st.CreateUser(ctx, dana))
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(hash string, ttl time.Duration) *store.SignInState {
		s := &store.SignInState{StateHash: hash, BrowserHash: "browser-" + hash, UserID: dana.ID, Issuer: "https://idp.example", ExpiresAt: now.Add(ttl)}
		must(t, st.CreateSignInState(ctx, s))
		if s.CreatedAt.IsZero() {
			t.Fatalf("no creation time: %+v", s)
		}
		return s
	}
	mk("h1", 10*time.Minute)
	wantErr(t, st.CreateSignInState(ctx, &store.SignInState{StateHash: "h1", BrowserHash: "x", UserID: dana.ID, Issuer: "i", ExpiresAt: now.Add(time.Minute)}), store.ErrConflict)
	wantErr(t, st.CreateSignInState(ctx, &store.SignInState{StateHash: "h-nobody", BrowserHash: "x", UserID: 987654, Issuer: "i", ExpiresAt: now.Add(time.Minute)}), store.ErrNotFound)
	got, err := st.ConsumeSignInState(ctx, "h1", now)
	must(t, err)
	if got.BrowserHash != "browser-h1" || got.UserID != dana.ID || got.Issuer != "https://idp.example" || got.UsedAt == nil || !got.ExpiresAt.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("consumed %+v", got)
	}
	if _, err := st.ConsumeSignInState(ctx, "h1", now); err != store.ErrNotFound {
		t.Fatalf("spent twice: %v", err)
	}
	if _, err := st.ConsumeSignInState(ctx, "never", now); err != store.ErrNotFound {
		t.Fatalf("unknown: %v", err)
	}
	mk("h2", time.Minute)
	if _, err := st.ConsumeSignInState(ctx, "h2", now.Add(time.Minute)); err != store.ErrNotFound {
		t.Fatalf("spent at its expiry: %v", err)
	}
	mk("h3", time.Hour)
	if n, err := st.SweepSignInStates(ctx, now.Add(11*time.Minute)); err != nil || n != 2 {
		t.Fatalf("swept %d (%v), want the two expired, the spent one included", n, err)
	}
	if _, err := st.ConsumeSignInState(ctx, "h3", now); err != nil {
		t.Fatalf("a live state was swept: %v", err)
	}
	mk("h4", time.Hour)
	must(t, st.DeleteUser(ctx, dana.ID))
	if _, err := st.ConsumeSignInState(ctx, "h4", now); err != store.ErrNotFound {
		t.Fatalf("a deleted user's sign-in is still spendable: %v", err)
	}
}
