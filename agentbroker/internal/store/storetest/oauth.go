package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testCredentialOAuth proves the oauth_client registration fields round-trip
// (Phase 27) and that the secret column stays the only sealed value.
func testCredentialOAuth(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "up")
	c := &store.Credential{TargetID: tg.ID, Kind: store.CredOAuthClient, TokenURL: "https://idp.example/token", ClientID: "pamvmcp-gw", Scope: "mcp:tools", SecretEnc: "v1:sealed"}
	must(t, st.CreateCredential(ctx, c))
	got, err := st.GetCredential(ctx, c.ID)
	must(t, err)
	if got.Kind != store.CredOAuthClient || got.TokenURL != c.TokenURL || got.ClientID != "pamvmcp-gw" || got.Scope != "mcp:tools" || got.SecretEnc != "v1:sealed" || got.HeaderName != "" {
		t.Fatalf("%+v", got)
	}
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 1 || list[0].TokenURL != c.TokenURL || list[0].ClientID != "pamvmcp-gw" {
		t.Fatalf("%+v", list)
	}
	// A reserved id inserted sealed carries the registration too.
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	r := &store.Credential{ID: rid, TargetID: tg.ID, Kind: store.CredOAuthClient, TokenURL: "https://idp.example/t2", ClientID: "c2", SecretEnc: "v1:x",
		ClientAuth: "private_key_jwt", AuthIssuer: "https://idp.example"}
	must(t, st.CreateCredential(ctx, r))
	if again, _ := st.GetCredential(ctx, rid); again.TokenURL != "https://idp.example/t2" || again.Scope != "" {
		t.Fatalf("%+v", again)
	}
	// How the client authenticates round-trips, by id and in a listing (Phase
	// 63); a row that does not say reads back as the secret it always was.
	if again, _ := st.GetCredential(ctx, rid); again.ClientAuth != "private_key_jwt" || again.AuthIssuer != "https://idp.example" {
		t.Fatalf("client_auth: %+v", again)
	}
	if got.ClientAuth != "" {
		t.Fatalf("a client with a secret reads back as %q", got.ClientAuth)
	}
	list, err = st.ListCredentials(ctx, tg.ID)
	must(t, err)
	auths := map[int64]string{}
	for _, x := range list {
		auths[x.ID] = x.ClientAuth
	}
	if auths[rid] != "private_key_jwt" || auths[c.ID] != "" {
		t.Fatalf("listed client_auth: %v", auths)
	}
	// Bearer and header rows are unaffected: the new columns read back empty.
	b := &store.Credential{TargetID: tg.ID, Kind: store.CredBearer, SecretEnc: "v1:b"}
	must(t, st.CreateCredential(ctx, b))
	if bb, _ := st.GetCredential(ctx, b.ID); bb.TokenURL != "" || bb.ClientID != "" || bb.Scope != "" || bb.ClientAuth != "" {
		t.Fatalf("%+v", bb)
	}
}
