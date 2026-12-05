package auth

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestResolveRefusesLockedAndExpired proves the resolver honours an
// administrator's lock and a token's expiry (Phase 242) on BOTH paths a
// local identity authenticates through: its own token, and a login session
// minted for it. An expired lock lifts by itself.
func TestResolveRefusesLockedAndExpired(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	r, err := NewResolver(st, "bootstrap", "")
	if err != nil {
		t.Fatal(err)
	}
	tok := "alice-token"
	u := &store.User{Username: "alice", Role: "user", TokenHash: TokenHash(tok)}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	sessTok := "alice-session"
	if err := st.CreateSession(ctx, &store.Session{Username: "alice", Role: "user", TokenHash: TokenHash(sessTok), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	mustResolve := func(key string, want bool, why string) {
		t.Helper()
		_, err := r.Resolve(ctx, key)
		if (err == nil) != want {
			t.Fatalf("%s: resolve err=%v, want ok=%v", why, err, want)
		}
	}
	mustResolve(tok, true, "token before lock")
	mustResolve(sessTok, true, "session before lock")

	if err := st.SetUserLock(ctx, u.ID, "incident", nil); err != nil {
		t.Fatal(err)
	}
	mustResolve(tok, false, "token while locked")
	mustResolve(sessTok, false, "session while locked")

	past := time.Now().Add(-time.Minute)
	if err := st.SetUserLock(ctx, u.ID, "incident", &past); err != nil {
		t.Fatal(err)
	}
	mustResolve(tok, true, "token after the lock's until passed")

	if err := st.SetUserLock(ctx, u.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Second)
	if err := st.RotateUserToken(ctx, u.ID, TokenHash(tok), &expired); err != nil {
		t.Fatal(err)
	}
	mustResolve(tok, false, "expired token")
	mustResolve(sessTok, true, "a login session is not the token: it lives by its own expiry")
	future := time.Now().Add(time.Hour)
	if err := st.RotateUserToken(ctx, u.ID, TokenHash(tok), &future); err != nil {
		t.Fatal(err)
	}
	mustResolve(tok, true, "token with a future expiry")
}

// TestALockBindsThePersonHoweverTheirRowWasSpelled proves the two things an
// administrator reaches for in an incident work on a directory user whose
// local row was created with capitals. A sign-in through LDAP or RADIUS is
// always named in lower case; SCIM and POST /api/users keep the capitals they
// are given. The lock and the deactivation used to be looked up by the exact
// text of the session's name, found no row, and bound nothing: the session
// kept resolving.
func TestALockBindsThePersonHoweverTheirRowWasSpelled(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	r, err := NewResolver(st, "bootstrap", "")
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{Username: "Alice@Corp.Example", Role: "user", TokenHash: TokenHash("never-presented")}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	sessTok := "directory-session"
	if err := st.CreateSession(ctx, &store.Session{Username: "alice@corp.example", Role: "user", TokenHash: TokenHash(sessTok), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	resolves := func() bool { _, err := r.Resolve(ctx, sessTok); return err == nil }

	if !resolves() {
		t.Fatal("the directory session does not resolve before anything is done to the row")
	}
	if err := st.SetUserLock(ctx, u.ID, "incident", nil); err != nil {
		t.Fatal(err)
	}
	if resolves() {
		t.Fatal("the row is locked and the person's directory session still resolves: the lock was looked up under another spelling")
	}
	if err := st.SetUserLock(ctx, u.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	if !resolves() {
		t.Fatal("the lock was lifted and the session does not resolve")
	}
	if err := st.UpdateUserActive(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if resolves() {
		t.Fatal("the row was deactivated (what SCIM does when someone leaves) and their directory session still resolves")
	}
}

// TestADenyBindsThePersonHoweverItWasTyped proves a deny rule names a person,
// not a spelling: typed "Alice", it refuses the directory user alice. Only
// refusals are read this way. An allow typed with a capital still does not
// match, because reading it loosely would hand access to a second identity
// that differs only in case.
func TestADenyBindsThePersonHoweverItWasTyped(t *testing.T) {
	alice := &Principal{Name: "alice", Role: RoleUser}
	deny := []store.TargetGrant{{SubjectType: "user", Subject: "Alice", Effect: store.GrantDeny}}
	if !DeniedByLabelRule(alice, deny, time.Now()) {
		t.Fatal("a deny typed \"Alice\" does not refuse the directory user alice")
	}
	if DeniedByLabelRule(&Principal{Name: "alicia", Role: RoleUser}, deny, time.Now()) {
		t.Fatal("a deny for Alice refused somebody else")
	}
	if SubjectMatches(alice, "user", "Alice") {
		t.Fatal("an ALLOW typed \"Alice\" matched alice: only a refusal may be read ignoring case")
	}
}
