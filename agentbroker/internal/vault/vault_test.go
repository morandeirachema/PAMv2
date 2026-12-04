package vault

import (
	"context"
	"strings"
	"testing"
)

func newTestVault(t *testing.T) *Vault {
	t.Helper()
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(mk)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRoundTrip(t *testing.T) {
	v := newTestVault(t)
	ctx := context.Background()
	tok, err := v.Encrypt(ctx, "s3cret", "target:1/cred:2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "v1:") {
		t.Fatalf("token lacks version prefix: %q", tok)
	}
	pt, err := v.Decrypt(ctx, tok, "target:1/cred:2")
	if err != nil {
		t.Fatal(err)
	}
	if pt != "s3cret" {
		t.Fatalf("got %q", pt)
	}
}

func TestAADBinding(t *testing.T) {
	v := newTestVault(t)
	ctx := context.Background()
	tok, _ := v.Encrypt(ctx, "s3cret", "target:1/cred:2")
	if _, err := v.Decrypt(ctx, tok, "target:1/cred:3"); err == nil {
		t.Fatal("token copied onto another record must not decrypt")
	}
}

func TestTamperAndVersion(t *testing.T) {
	v := newTestVault(t)
	ctx := context.Background()
	tok, _ := v.Encrypt(ctx, "s3cret", "a")
	b := []byte(tok)
	b[len(b)-1] ^= 0x01
	if _, err := v.Decrypt(ctx, string(b), "a"); err == nil {
		t.Fatal("tampered token must fail")
	}
	if _, err := v.Decrypt(ctx, "v9:abc", "a"); err == nil {
		t.Fatal("unknown version must fail")
	}
	// A different master key must not open the token.
	other := newTestVault(t)
	if _, err := other.Decrypt(ctx, tok, "a"); err == nil {
		t.Fatal("other KEK must fail")
	}
}

func TestDistinctTokens(t *testing.T) {
	v := newTestVault(t)
	ctx := context.Background()
	a, _ := v.Encrypt(ctx, "same", "x")
	b, _ := v.Encrypt(ctx, "same", "x")
	if a == b {
		t.Fatal("two encryptions of the same plaintext must differ (fresh DEK + nonce)")
	}
}

func TestBadMasterKey(t *testing.T) {
	for _, k := range []string{"", "not-base64!!", "c2hvcnQ"} {
		if _, err := New(k); err == nil {
			t.Fatalf("master key %q accepted", k)
		}
	}
}
