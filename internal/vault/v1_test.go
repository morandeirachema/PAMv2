package vault_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/vault/vaulttest"
)

// goldenKey is a test master key: the bytes 1 to 32.
const goldenKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

// goldenV1 are tokens the agent broker's own vault sealed under goldenKey,
// printed by that code (agentbroker/internal/vault) before PAMv2's Phase 2
// deleted it. They pin the format a database written before then holds.
var goldenV1 = []struct{ plaintext, aad, token string }{
	{"correct horse battery staple", "credential:7:12", "v1:ADzYgwnohkHD7Jfex4Hz43oV_5MCha8Tsygs5qhG6m_mCRIc8AcS7SSIR0tPNavvd1h7eNxgQWvq12ndIp02C1falSaK4xq0mOuQrEBUY4pQ0it9Im6H7j2D3RLIXuCZRpGR_tAxB9qBuVktox9ukmiWuaE0MA"},
	{"", "key:chain-hmac", "v1:ADx09PB77dgvJ7uE8vCK8iCAdeHHS0Pu_b7R5IAgFDrgJ3hHwxp_0M3EUhujCldlb-siJqeUfUNlsvBSNpiJA5RbyHGrPtTrwEWbNbmbT5FIjG18TOw4rzyl"},
	{`{"exit":0,"stdout":"ok"}`, "outcome:call_0123456789abcdef", "v1:ADwduUw2lMNvqqfsDgmVoJAiopUjUqmcWpTzeMuSFjRNR8namjJrwX5feOVPG_k3OyXOuBI6473czD7tOPpTHwJQxEhk6VTmlTH_wTqZ2-wYVzOLK41QnYEyaPm533gWfNOdOLAVIu7t-9cooJElYk7x"},
}

func newVault(t *testing.T) *vault.Vault {
	t.Helper()
	key, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestReadsV1OpensWhatTheAgentBrokerSealed(t *testing.T) {
	ctx := context.Background()
	plain := newVault(t)
	v, err := plain.ReadsV1(goldenKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range goldenV1 {
		got, err := v.Decrypt(ctx, g.token, g.aad)
		if err != nil || got != g.plaintext {
			t.Fatalf("%s: got %q, %v", g.aad, got, err)
		}
		if vault.IsCurrent(g.token) {
			t.Fatalf("%s: a v1: token reads as current", g.aad)
		}
	}
	g := goldenV1[0]

	// Without ReadsV1 a v1: token is a version the vault does not know.
	if _, err := plain.Decrypt(ctx, g.token, g.aad); !errors.Is(err, vault.ErrInvalidToken) {
		t.Fatalf("a vault without ReadsV1 opened a v1: token: %v", err)
	}
	// The binding to its row holds: under another AAD it does not open.
	if _, err := v.Decrypt(ctx, g.token, "credential:7:13"); !errors.Is(err, vault.ErrInvalidToken) {
		t.Fatalf("a v1: token opened under another row's AAD: %v", err)
	}
	// Nor under another master key.
	other, err := plain.ReadsV1(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Decrypt(ctx, g.token, g.aad); !errors.Is(err, vault.ErrInvalidToken) {
		t.Fatalf("a v1: token opened under another master key: %v", err)
	}
	// Nor with a byte of it changed.
	b := []byte(g.token)
	b[len(b)-5] ^= 1
	if _, err := v.Decrypt(ctx, string(b), g.aad); !errors.Is(err, vault.ErrInvalidToken) {
		t.Fatalf("a tampered v1: token opened: %v", err)
	}

	// It writes v2: under its own KEK, which the vault without ReadsV1 opens.
	tok, err := v.Encrypt(ctx, "new secret", "target:1/cred:2")
	if err != nil || !vault.IsCurrent(tok) || !strings.HasPrefix(tok, "v2:") {
		t.Fatalf("Encrypt wrote %q, %v", tok, err)
	}
	if got, err := plain.Decrypt(ctx, tok, "target:1/cred:2"); err != nil || got != "new secret" {
		t.Fatalf("the v2: token it wrote: %q, %v", got, err)
	}
}

func TestReadsV1RefusesAKeyThatIsNotOne(t *testing.T) {
	plain := newVault(t)
	for _, k := range []string{"", "too-short", strings.Repeat("A", 44) + "!"} {
		if _, err := plain.ReadsV1(k); err == nil {
			t.Fatalf("ReadsV1(%q) accepted it", k)
		}
	}
}

func TestSealV1MakesWhatTheAgentBrokerWrote(t *testing.T) {
	ctx := context.Background()
	tok, err := vaulttest.SealV1(goldenKey, "pw", "target:1/cred:2")
	if err != nil {
		t.Fatal(err)
	}
	// The same envelope as the golden tokens: v1:, then the length of the
	// wrapped key in two bytes, 60 (nonce, key, tag).
	for _, s := range []string{tok, goldenV1[0].token} {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "v1:"))
		if err != nil || len(raw) < 2 || binary.BigEndian.Uint16(raw) != 60 {
			t.Fatalf("not the agent broker's envelope: %q", s[:8])
		}
	}
	v, err := newVault(t).ReadsV1(goldenKey)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Decrypt(ctx, tok, "target:1/cred:2"); err != nil || got != "pw" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestKEKOptionsFromEnv(t *testing.T) {
	t.Setenv("PAM_NEW_KEK_PROVIDER", "vault-transit")
	t.Setenv("PAM_NEW_KEK_TRANSIT_ADDR", "https://vault.example:8200")
	t.Setenv("PAM_NEW_MASTER_KEY", "")
	o := vault.KEKOptionsFromEnv("NEW_")
	if o.Provider != "vault-transit" || o.TransitAddr != "https://vault.example:8200" {
		t.Fatalf("%+v", o)
	}
	t.Setenv("PAM_KEK_PROVIDER", "")
	t.Setenv("PAM_MASTER_KEY", goldenKey)
	if o := vault.KEKOptionsFromEnv(""); o.Provider != "local" || o.MasterKey != goldenKey {
		t.Fatalf("the provider defaults to local, with PAM_MASTER_KEY: %+v", o)
	}
}
