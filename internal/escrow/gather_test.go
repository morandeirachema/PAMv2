package escrow_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/escrow"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// A minting token (PAMv2's Phase 31) never leaves in an export: it makes
// session tokens through the gateway, which nothing outside PAMv2 needs, and
// in a reader's hands it would make them outside every gate. The export says
// it was left out, and carries the password beside it.
func TestAnExportLeavesAMintingTokenOut(t *testing.T) {
	ctx := context.Background()
	key, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	tgt := &store.Target{Name: "kind", Host: "kind.example", Port: 6443, Protocol: "kubernetes"}
	if err := st.CreateTarget(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, typ, tmpl, secret string }{
		{"pamv2-exec-minter", store.SecretTypeK8sTokenRequest, "pamv2-exec/pamv2-exec", "the-minting-token"},
		{"reader", store.SecretTypeK8sToken, "", "a-standing-token"},
	} {
		cred := &store.Credential{TargetID: tgt.ID, Username: c.user, SecretType: c.typ, Template: c.tmpl}
		if err := st.CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		enc, err := v.Encrypt(ctx, c.secret, store.CredentialAAD(tgt.ID, cred.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	p, err := escrow.Gather(ctx, st, v, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Secrets) != 1 || p.Secrets[0].Username != "reader" {
		t.Fatalf("secrets: %+v", p.Secrets)
	}
	if len(p.LeftOut) != 1 || p.LeftOut[0].Username != "pamv2-exec-minter" || !strings.Contains(p.LeftOut[0].Why, "minting token") {
		t.Fatalf("left out: %+v", p.LeftOut)
	}
}
