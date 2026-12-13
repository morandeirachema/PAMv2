package vault_test

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"os"
	"testing"

	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestATokenMovesBetweenBuilds (PAMv2's Phase 22): a token sealed as every
// build before the FIPS one sealed it (cipher.NewGCM with a nonce of the
// caller's own, for the data key and the local KEK's wrap; the fixture was
// made with that code) opens in this build, whichever it is; and what this
// build seals opens again under the same key. The standard and the FIPS
// build of pam-server run this test, so a database moves between them.
func TestATokenMovesBetweenBuilds(t *testing.T) {
	raw, err := os.ReadFile("testdata/standard-build-token.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		MasterKey string `json:"master_key"`
		AAD       string `json:"aad"`
		Plaintext string `json:"plaintext"`
		Token     string `json:"token"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(fx.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := v.Decrypt(ctx, fx.Token, fx.AAD)
	if err != nil || got != fx.Plaintext {
		t.Fatalf("the standard build's token in the %s build: %q %v", buildName(), got, err)
	}
	again, err := v.Encrypt(ctx, fx.Plaintext, fx.AAD)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Decrypt(ctx, again, fx.AAD); err != nil || got != fx.Plaintext {
		t.Fatalf("this build's own token: %q %v", got, err)
	}
	if _, err := v.Decrypt(ctx, fx.Token, "target:7/cred:12"); err == nil {
		t.Fatal("opened under another AAD")
	}
}

func buildName() string {
	if fips140.Enforced() {
		return "FIPS"
	}
	return "standard"
}
