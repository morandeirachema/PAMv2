package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testOAuthLogin (Phase 48; the browser's hash, Phase 53): an oauth_login credential's public fields and a
// target's user_login round-trip on every read path; one login per target
// and user; a pending login is spent once, by exactly one caller, and never
// after its expiry; connecting is conditional on the pending envelope and
// happens once; the sweep returns what expired; and a credential or a target
// that goes takes its pending logins with it.
func testOAuthLogin(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tg := &store.Target{Name: "notes", Kind: store.TargetKindMCP, URL: "https://notes.example/mcp", UserLogin: true}
	must(t, st.CreateTarget(ctx, tg))
	plain := mkTarget(t, st, "plain")
	for _, id := range []int64{tg.ID, plain.ID} {
		got, err := st.GetTarget(ctx, id)
		must(t, err)
		if got.UserLogin != (id == tg.ID) {
			t.Fatalf("target %d read back with user_login %v", id, got.UserLogin)
		}
	}
	if byName, err := st.GetTargetByName(ctx, "notes"); err != nil || !byName.UserLogin {
		t.Fatalf("by name: %+v %v", byName, err)
	}
	all, err := st.ListTargets(ctx)
	must(t, err)
	for _, x := range all {
		if x.UserLogin != (x.ID == tg.ID) {
			t.Fatalf("listed target %s with user_login %v", x.Name, x.UserLogin)
		}
	}

	login := func(user string) *store.Credential {
		return &store.Credential{TargetID: tg.ID, Kind: store.CredOAuthLogin, TokenURL: "https://as.example/token", ClientID: "dyn-001", Scope: "read",
			RevokeURL: "https://as.example/revoke", Resource: "https://notes.example/mcp", ForUser: user, SecretEnc: "sealed-pending-" + user}
	}
	alice := login("alice")
	must(t, st.CreateCredential(ctx, alice))
	wantErr(t, st.CreateCredential(ctx, login("alice")), store.ErrConflict) // one login per target and user
	erin := login("erin")
	must(t, st.CreateCredential(ctx, erin))
	shared := login("")
	must(t, st.CreateCredential(ctx, shared))
	wantErr(t, st.CreateCredential(ctx, login("")), store.ErrConflict)
	// The rule is about logins: another kind on the same target is not it.
	must(t, st.CreateCredential(ctx, &store.Credential{TargetID: tg.ID, Kind: store.CredBearer, SecretEnc: "sealed-bearer"}))
	// And about one target: the same user logs in to another.
	other := login("alice")
	other.TargetID = plain.ID
	must(t, st.CreateCredential(ctx, other))

	pending := func(where string, c *store.Credential, user string) {
		t.Helper()
		if c.Kind != store.CredOAuthLogin || c.ForUser != user || c.RevokeURL != "https://as.example/revoke" || c.Resource != "https://notes.example/mcp" ||
			c.TokenURL != "https://as.example/token" || c.ClientID != "dyn-001" || c.Connected() || c.ConnectedAt != nil {
			t.Fatalf("%s: %+v", where, c)
		}
	}
	got, err := st.GetCredential(ctx, alice.ID)
	must(t, err)
	pending("by id", got, "alice")
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 4 {
		t.Fatalf("%d credentials on the target, want 4", len(list))
	}
	pending("listed", &list[0], "alice")
	pending("listed", &list[2], "")
	if list[3].Kind != store.CredBearer || list[3].ForUser != "" || list[3].RevokeURL != "" || list[3].Connected() {
		t.Fatalf("a credential of another kind: %+v", list[3])
	}

	// A pending login: created for a credential that exists, spent once.
	wantErr(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-none", CredentialID: 999999, StartedBy: "admin", ExpiresAt: now.Add(time.Minute)}), store.ErrNotFound)
	l := &store.OAuthLogin{StateHash: "h-alice", CredentialID: alice.ID, StartedBy: "alice", BrowserHash: "browser-of-alice", ExpiresAt: now.Add(10 * time.Minute)}
	must(t, st.CreateOAuthLogin(ctx, l))
	if l.CreatedAt.IsZero() {
		t.Fatal("created_at not assigned")
	}
	wantErr(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-alice", CredentialID: erin.ID, StartedBy: "x", ExpiresAt: now.Add(time.Minute)}), store.ErrConflict)
	must(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-stale", CredentialID: erin.ID, StartedBy: "admin", ExpiresAt: now.Add(-time.Second)}))
	must(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-shared", CredentialID: shared.ID, StartedBy: "admin", ExpiresAt: now.Add(10 * time.Minute)}))
	must(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-other", CredentialID: other.ID, StartedBy: "admin", ExpiresAt: now.Add(10 * time.Minute)}))
	for _, h := range []string{"h-never-minted", "h-stale"} {
		_, err := st.ConsumeOAuthLogin(ctx, h, now)
		wantErr(t, err, store.ErrNotFound)
	}
	_, err = st.ConsumeOAuthLogin(ctx, "h-alice", now.Add(10*time.Minute)) // at its expiry it is over
	wantErr(t, err, store.ErrNotFound)
	spent, err := st.ConsumeOAuthLogin(ctx, "h-alice", now.Add(time.Minute))
	must(t, err)
	if spent.CredentialID != alice.ID || spent.StartedBy != "alice" || spent.BrowserHash != "browser-of-alice" || spent.UsedAt == nil || !spent.ExpiresAt.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("the spent login: %+v", spent)
	}
	_, err = st.ConsumeOAuthLogin(ctx, "h-alice", now.Add(time.Minute))
	wantErr(t, err, store.ErrNotFound)

	// Connecting: on the envelope that was read, once.
	wantErr(t, st.ConnectCredential(ctx, alice.ID, "another-envelope", "sealed-live", "read write", now), store.ErrConflict)
	wantErr(t, st.ConnectCredential(ctx, 999999, "x", "y", "", now), store.ErrNotFound)
	must(t, st.ConnectCredential(ctx, alice.ID, "sealed-pending-alice", "sealed-live", "read write", now))
	wantErr(t, st.ConnectCredential(ctx, alice.ID, "sealed-live", "sealed-again", "read", now), store.ErrConflict)
	got, err = st.GetCredential(ctx, alice.ID)
	must(t, err)
	if !got.Connected() || !got.ConnectedAt.Equal(now) || got.SecretEnc != "sealed-live" || got.Scope != "read write" || got.RotatedAt != nil || got.ForUser != "alice" {
		t.Fatalf("a connected credential: %+v", got)
	}
	// The row is the store's: editing what a read returned edits nothing.
	*got.ConnectedAt = now.Add(-time.Hour)
	if again, _ := st.GetCredential(ctx, alice.ID); !again.ConnectedAt.Equal(now) {
		t.Fatal("a caller edited the stored connected_at")
	}
	// A rotated refresh token swaps the envelope and leaves the connection.
	must(t, st.RotateCredentialSecret(ctx, alice.ID, "sealed-live", "sealed-rotated", now.Add(time.Hour)))
	if got, _ := st.GetCredential(ctx, alice.ID); !got.Connected() || got.SecretEnc != "sealed-rotated" || got.RotatedAt == nil || got.Scope != "read write" {
		t.Fatalf("after a rotation: %+v", got)
	}
	if got, _ := st.GetCredential(ctx, erin.ID); got.Connected() || got.SecretEnc != "sealed-pending-erin" {
		t.Fatalf("another user's login: %+v", got)
	}

	// The sweep returns what expired and nothing else.
	gone, err := st.SweepOAuthLogins(ctx, now.Add(time.Minute))
	must(t, err)
	if len(gone) != 1 || gone[0].StateHash != "h-stale" || gone[0].CredentialID != erin.ID {
		t.Fatalf("swept: %+v", gone)
	}
	// A credential that goes takes its pending login with it, and so does a target.
	must(t, st.DeleteCredential(ctx, shared.ID))
	_, err = st.ConsumeOAuthLogin(ctx, "h-shared", now)
	wantErr(t, err, store.ErrNotFound)
	must(t, st.DeleteTarget(ctx, plain.ID))
	_, err = st.ConsumeOAuthLogin(ctx, "h-other", now)
	wantErr(t, err, store.ErrNotFound)
	if gone, err := st.SweepOAuthLogins(ctx, now.Add(time.Hour)); err != nil || len(gone) != 1 || gone[0].StateHash != "h-alice" {
		t.Fatalf("the last sweep: %+v %v", gone, err)
	}
	// The slot is free again for the user whose login was deleted.
	must(t, st.CreateCredential(ctx, login("")))
}
