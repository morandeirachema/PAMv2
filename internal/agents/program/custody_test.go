package program

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/vault"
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
	if !strings.HasPrefix(sealed, "v2:") {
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

// TestTheChainKeyIsCarried is PAMv2's Phase 15: an agent broker database moved
// beside a server's loses its chain key to the server's, which has the same
// name. -carry-chain-key seals it a second time as audit_hmac_key_before; the
// chain this program wrote before the move is then verified under the carried
// key, and under the key in custody when none was carried. A second carry
// keeps it, and a carried key that is another chain's is never replaced.
func TestTheChainKeyIsCarried(t *testing.T) {
	ctx := context.Background()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := memstore.New()
	brokers, sign, err := loadChainKeys(ctx, st, v, "")
	if err != nil {
		t.Fatal(err)
	}
	// The agent broker's chain, written under its own key.
	chain, err := auditchain.New(brokers, sign, st)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := chain.Append(ctx, auditchain.Event{Actor: "bot", Action: "tool_call.requested", Detail: "n:" + string(rune('0'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := beforeChainKey(ctx, st, v, brokers); err != nil || string(got) != string(brokers) {
		t.Fatalf("nothing carried: the key in custody: %v", err)
	}
	if msg, err := carryChainKey(ctx, st, v); err != nil || !strings.HasPrefix(msg, "carried") {
		t.Fatalf("carry: %q %v", msg, err)
	}
	if msg, err := carryChainKey(ctx, st, v); err != nil || !strings.HasPrefix(msg, "kept") {
		t.Fatalf("a second carry: %q %v", msg, err)
	}
	// In the server's database the key in custody is the server's.
	servers, _ := auditchain.GenerateKeyText()
	serverKey, _ := auditchain.ParseKeyText(servers)
	verify := func(key []byte) bool {
		t.Helper()
		c, err := auditchain.New(key, sign, st)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Verify(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		return res.OK
	}
	if verify(serverKey) {
		t.Fatal("the chain verifies under the server's key: the test proves nothing")
	}
	before, err := beforeChainKey(ctx, st, v, serverKey)
	if err != nil || !verify(before) {
		t.Fatalf("the chain from before the move does not verify under the carried key: %v", err)
	}
	// A carried key that is not this chain's is never replaced.
	other := memstore.New()
	if _, _, err := loadChainKeys(ctx, other, v, ""); err != nil {
		t.Fatal(err)
	}
	stale, _ := v.Encrypt(ctx, servers, store.KeyMaterialAAD(custodyHMACKeyBefore))
	if err := other.PutKeyMaterial(ctx, custodyHMACKeyBefore, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := carryChainKey(ctx, other, v); err == nil || !strings.Contains(err.Error(), "refusing to replace") {
		t.Fatalf("a carried key of another chain: %v", err)
	}
}
