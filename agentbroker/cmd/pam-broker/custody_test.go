package main

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// TestCustodyConverges: the chain keys are generated once, sealed in the store,
// and every later start (and every replica) opens the same ones; an explicit
// key seeds custody and a disagreeing one refuses to start.
func TestCustodyConverges(t *testing.T) {
	ctx := context.Background()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := memstore.New()

	hmac1, sign1, err := loadChainKeys(ctx, st, v, "")
	if err != nil {
		t.Fatal(err)
	}
	hmac2, sign2, err := loadChainKeys(ctx, st, v, "")
	if err != nil || string(hmac1) != string(hmac2) || !sign1.Equal(sign2) {
		t.Fatal("a second start must open the same keys")
	}
	sealed, _ := st.GetKeyMaterial(ctx, custodyHMACKey)
	if !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("key material not vault-sealed: %q", sealed)
	}
	// Another vault (wrong PAM_MASTER_KEY) cannot open custody: fail loud.
	mk2, _ := vault.GenerateMasterKey()
	v2, _ := vault.New(mk2)
	if _, _, err := loadChainKeys(ctx, st, v2, ""); err == nil || !strings.Contains(err.Error(), "PAM_MASTER_KEY") {
		t.Fatalf("wrong master key must refuse: %v", err)
	}
	// An explicit key that disagrees with custody refuses rather than forking.
	other, _ := auditchain.GenerateKeyText()
	if _, _, err := loadChainKeys(ctx, st, v, other); err == nil || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("disagreeing explicit key must refuse: %v", err)
	}
	// A fresh store seeded with an explicit key uses exactly that key.
	st2 := memstore.New()
	explicit, _ := auditchain.GenerateKeyText()
	want, _ := auditchain.ParseKeyText(explicit)
	got, _, err := loadChainKeys(ctx, st2, v, explicit)
	if err != nil || string(got) != string(want) {
		t.Fatalf("explicit key not honoured: %v", err)
	}
	if _, _, err := loadChainKeys(ctx, st2, v, explicit); err != nil {
		t.Fatal("the same explicit key must keep starting")
	}
}

func TestSSLModeOf(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://u@h/db?sslmode=verify-full": "verify-full",
		"postgres://u@h/db?sslmode=disable":     "disable",
		"postgres://u@h/db":                     "prefer",
		"::bad":                                 "unknown",
	} {
		if got := sslModeOf(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
