package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testCredentialSSHCA proves an ssh_ca row keeps its public half beside the
// sealed private key (Phase 34), on both insert paths, and that other kinds
// read the column back empty.
func testCredentialSSHCA(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "host")
	const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample pamvmcp-ca"
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	c := &store.Credential{ID: rid, TargetID: tg.ID, Username: "deploy", Kind: store.CredSSHCA, PublicKey: line, SecretEnc: "v1:sealed-ca"}
	must(t, st.CreateCredential(ctx, c))
	got, err := st.GetCredential(ctx, rid)
	must(t, err)
	if got.Kind != store.CredSSHCA || got.PublicKey != line || got.SecretEnc != "v1:sealed-ca" || got.Username != "deploy" {
		t.Fatalf("%+v", got)
	}
	auto := &store.Credential{TargetID: tg.ID, Username: "ops", Kind: store.CredSSHCA, PublicKey: line + "2", SecretEnc: "v1:x"}
	must(t, st.CreateCredential(ctx, auto))
	pw := &store.Credential{TargetID: tg.ID, Username: "root", Kind: store.CredPassword, SecretEnc: "v1:pw"}
	must(t, st.CreateCredential(ctx, pw))
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 3 || list[0].PublicKey != line || list[1].PublicKey != line+"2" || list[2].PublicKey != "" {
		t.Fatalf("%+v", list)
	}
}
