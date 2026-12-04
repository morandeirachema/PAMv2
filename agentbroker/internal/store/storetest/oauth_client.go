package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testOAuthClient (Phase 56): a login keeps the authorization server it was
// made with, how its client was obtained and the scopes an upstream said it
// lacks; a pending login and a sign-in keep whether the server promised to
// name its issuer on every response.
func testOAuthClient(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC()
	tg := &store.Target{Name: "docs", Kind: store.TargetKindMCP, URL: "https://docs.example/mcp"}
	must(t, st.CreateTarget(ctx, tg))
	c := &store.Credential{TargetID: tg.ID, Kind: store.CredOAuthLogin, TokenURL: "https://as.example/token", ClientID: "https://pam.example/oauth/client.json",
		Scope: "read", Resource: "https://docs.example/mcp", SecretEnc: "sealed", AuthIssuer: "https://as.example", Registration: "metadata"}
	must(t, st.CreateCredential(ctx, c))
	plain := &store.Credential{TargetID: mkTarget(t, st, "plain-host").ID, Kind: "password", Username: "root", SecretEnc: "sealed-pw"}
	must(t, st.CreateCredential(ctx, plain))
	check := func(want store.Credential) {
		t.Helper()
		got, err := st.GetCredential(ctx, want.ID)
		must(t, err)
		listed, err := st.ListCredentials(ctx, want.TargetID)
		must(t, err)
		for _, x := range append([]store.Credential{*got}, listed...) {
			if x.ID == want.ID && (x.AuthIssuer != want.AuthIssuer || x.Registration != want.Registration || x.ScopeChallenge != want.ScopeChallenge) {
				t.Fatalf("credential %d read back as issuer %q registration %q challenge %q", x.ID, x.AuthIssuer, x.Registration, x.ScopeChallenge)
			}
		}
	}
	check(*c)
	must(t, st.SetScopeChallenge(ctx, c.ID, "read write:docs"))
	c.ScopeChallenge = "read write:docs"
	check(*c)
	wantErr(t, st.SetScopeChallenge(ctx, plain.ID, "x"), store.ErrNotFound) // only a login carries one
	wantErr(t, st.SetScopeChallenge(ctx, 987654, "x"), store.ErrNotFound)
	if got, _ := st.GetCredential(ctx, plain.ID); got.ScopeChallenge != "" {
		t.Fatal("a password credential took a scope challenge")
	}

	// A pending login keeps whether `iss` is required, both ways.
	for i, required := range []bool{true, false} {
		pending := &store.Credential{TargetID: tg.ID, Kind: store.CredOAuthLogin, TokenURL: "https://as.example/token", ClientID: "dyn",
			SecretEnc: "pending", ForUser: []string{"ann", "ben"}[i], ForUserIssuer: "https://idp.example", AuthIssuer: "https://as.example", Registration: "dcr"}
		must(t, st.CreateCredential(ctx, pending))
		hash := []string{"state-iss-a", "state-iss-b"}[i]
		must(t, st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: hash, CredentialID: pending.ID, StartedBy: "admin", BrowserHash: "b", IssRequired: required, ExpiresAt: now.Add(time.Minute)}))
		l, err := st.ConsumeOAuthLogin(ctx, hash, now)
		must(t, err)
		if l.IssRequired != required {
			t.Fatalf("a login started with iss_required %v came back %v", required, l.IssRequired)
		}
	}
	// And a sign-in.
	u := &store.User{Username: "sign-iss", Role: "auditor", TokenHash: "h-sign-iss"}
	must(t, st.CreateUser(ctx, u))
	for i, required := range []bool{true, false} {
		hash := []string{"signin-iss-a", "signin-iss-b"}[i]
		must(t, st.CreateSignInState(ctx, &store.SignInState{StateHash: hash, BrowserHash: "b", UserID: u.ID, Issuer: "https://idp.example", IssRequired: required, ExpiresAt: now.Add(time.Minute)}))
		s, err := st.ConsumeSignInState(ctx, hash, now)
		must(t, err)
		if s.IssRequired != required {
			t.Fatalf("a sign-in started with iss_required %v came back %v", required, s.IssRequired)
		}
	}
}
