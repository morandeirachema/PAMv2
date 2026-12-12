package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// testCredentialTemplate: an ephemeral_role credential keeps the template role
// it names (Phase 35), by id, in a listing and through a reserved id; every
// other kind reads it back empty.
func testCredentialTemplate(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "warehouse")
	c := &store.Credential{TargetID: tg.ID, Username: "pam_admin", Kind: store.CredEphemeralRole, Template: "reporting_ro", SecretEnc: "v1:sealed"}
	must(t, st.CreateCredential(ctx, c))
	got, err := st.GetCredential(ctx, c.ID)
	must(t, err)
	if got.Kind != store.CredEphemeralRole || got.Template != "reporting_ro" || got.Username != "pam_admin" || got.SecretEnc != "v1:sealed" {
		t.Fatalf("%+v", got)
	}
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	r := &store.Credential{ID: rid, TargetID: tg.ID, Username: "pam_admin2", Kind: store.CredEphemeralRole, Template: "Etl_Writer", SecretEnc: "v1:x"}
	must(t, st.CreateCredential(ctx, r))
	p := &store.Credential{TargetID: tg.ID, Username: "app", Kind: store.CredPassword, SecretEnc: "v1:p"}
	must(t, st.CreateCredential(ctx, p))
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 3 || list[0].Template != "reporting_ro" || list[1].Template != "Etl_Writer" || list[2].Template != "" {
		t.Fatalf("%+v", list)
	}
}

// testCredentialKinds: a credential of every kind the agent broker has is kept
// and read back, by id and in its target's list, with the fields its kind
// carries. Run over the inventory in the server's tables it is what pam-server
// stores: there a k8s_token_request credential was refused until PAMv2's
// Phase 15.
func testCredentialKinds(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "every-kind")
	ids := map[string]int64{}
	for _, kind := range store.CredKinds {
		c := &store.Credential{TargetID: tg.ID, Username: "u-" + kind, Kind: kind, SecretEnc: "v1:" + kind}
		switch kind {
		case store.CredEphemeralRole:
			c.Template = "reporting_ro"
		case store.CredK8sTokenRequest:
			c.Username, c.Template = "pamv2-agent-minter", "pamv2-agent-tools/pamv2-agent-tools"
		case store.CredHeader:
			c.HeaderName = "X-Api-Key"
		case store.CredOAuthClient, store.CredOAuthLogin:
			c.TokenURL, c.ClientID = "https://as.example/token", "client-"+kind
		}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatalf("a %s credential: %v", kind, err)
		}
		got, err := st.GetCredential(ctx, c.ID)
		if err != nil || got.Kind != kind || got.Username != c.Username || got.Template != c.Template || got.SecretEnc != c.SecretEnc {
			t.Fatalf("a %s credential read back: %+v %v", kind, got, err)
		}
		ids[kind] = c.ID
	}
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != len(store.CredKinds) {
		t.Fatalf("%d of %d kinds listed: %+v", len(list), len(store.CredKinds), list)
	}
	for _, c := range list {
		if ids[c.Kind] != c.ID {
			t.Fatalf("listed: %+v", c)
		}
	}
}
