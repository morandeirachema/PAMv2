package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testLoginIssuer (Phase 51, gap G61): a per-user login names the issuer of
// its user beside the user, on every read path, and one login per target is
// one per (issuer, subject): the same `sub` under two issuers is two people,
// each with a login of their own, and the same pair twice is refused.
func testLoginIssuer(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := &store.Target{Name: "wiki", Kind: store.TargetKindMCP, URL: "https://wiki.example/mcp", UserLogin: true}
	must(t, st.CreateTarget(ctx, tg))
	const corp, partner = "https://corp.example", "https://partner.example"
	login := func(issuer, user string) *store.Credential {
		return &store.Credential{TargetID: tg.ID, Kind: store.CredOAuthLogin, TokenURL: "https://as.example/token", ClientID: "dyn-002",
			ForUser: user, ForUserIssuer: issuer, SecretEnc: "sealed-pending-" + issuer + user}
	}
	a := login(corp, "1001")
	must(t, st.CreateCredential(ctx, a))
	wantErr(t, st.CreateCredential(ctx, login(corp, "1001")), store.ErrConflict)
	b := login(partner, "1001")
	must(t, st.CreateCredential(ctx, b))
	// A login from before the issuer was kept is a pair of its own.
	legacy := login("", "1001")
	must(t, st.CreateCredential(ctx, legacy))
	wantErr(t, st.CreateCredential(ctx, login("", "1001")), store.ErrConflict)
	// Reserved ids take the same path.
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	reserved := login(partner, "1002")
	reserved.ID = rid
	must(t, st.CreateCredential(ctx, reserved))

	want := map[int64]string{a.ID: corp, b.ID: partner, legacy.ID: "", reserved.ID: partner}
	for id, issuer := range want {
		c, err := st.GetCredential(ctx, id)
		must(t, err)
		if c.ForUserIssuer != issuer || (c.ForUser != "1001" && c.ForUser != "1002") {
			t.Fatalf("credential %d read back for %q of %q, want issuer %q", id, c.ForUser, c.ForUserIssuer, issuer)
		}
	}
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != len(want) {
		t.Fatalf("%d logins listed, want %d", len(list), len(want))
	}
	for _, c := range list {
		if c.ForUserIssuer != want[c.ID] {
			t.Fatalf("credential %d listed with issuer %q, want %q", c.ID, c.ForUserIssuer, want[c.ID])
		}
	}
	// A connection keeps its issuer.
	must(t, st.ConnectCredential(ctx, b.ID, b.SecretEnc, "sealed-connected", "read", time.Now().UTC()))
	c, err := st.GetCredential(ctx, b.ID)
	must(t, err)
	if !c.Connected() || c.ForUserIssuer != partner {
		t.Fatalf("connected: %+v", c)
	}
}
