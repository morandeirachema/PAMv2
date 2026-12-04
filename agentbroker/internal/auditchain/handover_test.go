package auditchain

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// TestSignerHandover: SetSignKey switches which key signs heads without
// touching the rows; a handover signature by the old key over the new public
// key verifies, and only in that direction.
func TestSignerHandover(t *testing.T) {
	kt, _ := GenerateKeyText()
	key, _ := ParseKeyText(kt)
	seed1, _ := GenerateSignSeedText()
	sk1, _ := ParseSignSeedText(seed1)
	seed2, _ := GenerateSignSeedText()
	sk2, _ := ParseSignSeedText(seed2)
	st := memstore.New()
	c, err := New(key, sk1, st)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Append(ctx, store.ChainEvent{Actor: "bot", Action: "a", Detail: "d"}); err != nil {
		t.Fatal(err)
	}
	pub1 := c.PublicKey()
	pub2 := sk2.Public().(ed25519.PublicKey)
	sig := c.SignHandover(pub2)
	if !VerifyHandover(pub1, pub2, sig) {
		t.Fatal("handover by the current signer does not verify")
	}
	if VerifyHandover(pub2, pub1, sig) || VerifyHandover(pub1, pub2, "nope") {
		t.Fatal("a swapped or garbage handover verifies")
	}
	if err := c.SetSignKey(sk2); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSignKey(ed25519.PrivateKey("short")); err == nil {
		t.Fatal("a malformed key was accepted")
	}
	head, err := c.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyHead(pub2, head) || VerifyHead(pub1, head) || head.KID != KeyID(pub2) {
		t.Fatal("the head is not signed by the new key alone")
	}
	// Rows are untouched: the chain still verifies under the same HMAC key.
	if _, err := c.Append(ctx, store.ChainEvent{Actor: "bot", Action: "b", Detail: "d"}); err != nil {
		t.Fatal(err)
	}
	res, err := c.Verify(ctx, 0)
	if err != nil || !res.OK || res.Count != 2 {
		t.Fatalf("verify after rotation: %+v %v", res, err)
	}
}
