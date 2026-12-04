package auditchain

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, _ := GenerateSignSeedText()
	k, err := ParseSignSeedText(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func entry(k ed25519.PrivateKey, from int64, handover string) LineageEntry {
	pub := k.Public().(ed25519.PublicKey)
	return LineageEntry{Name: "n", KID: KeyID(pub), PublicKey: hex.EncodeToString(pub), FromID: from, Handover: handover}
}

// TestVerifyLineage (Phase 43): a root, then keys each endorsed by the one
// before; anything else is refused.
func TestVerifyLineage(t *testing.T) {
	k0, k1, k2 := newKey(t), newKey(t), newKey(t)
	c, err := New(make([]byte, KeySize), k0, memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	h1 := c.SignHandover(k1.Public().(ed25519.PublicKey))
	_ = c.SetSignKey(k1)
	h2 := c.SignHandover(k2.Public().(ed25519.PublicKey))
	good := []LineageEntry{entry(k0, 0, ""), entry(k1, 5, h1), entry(k2, 9, h2)}
	keys, err := VerifyLineage(good)
	if err != nil || len(keys) != 3 {
		t.Fatalf("%v %v", keys, err)
	}
	bad := map[string][]LineageEntry{
		"empty":            nil,
		"endorsed root":    {entry(k0, 0, h1)},
		"not endorsed":     {entry(k0, 0, ""), entry(k2, 5, h1)},
		"skipped a key":    {entry(k0, 0, ""), entry(k2, 5, h2)},
		"from not later":   {entry(k0, 0, ""), entry(k1, 5, h1), entry(k2, 5, h2)},
		"repeated key":     {entry(k0, 0, ""), entry(k1, 5, h1), entry(k1, 9, h1)},
		"wrong kid":        {func() LineageEntry { e := entry(k0, 0, ""); e.KID = "0000000000000000"; return e }()},
		"not a public key": {func() LineageEntry { e := entry(k0, 0, ""); e.PublicKey = "zz"; return e }()},
	}
	for name, l := range bad {
		if _, err := VerifyLineage(l); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestSignEvidence: an evidence signature verifies over its body only, under
// its own key only, and is never a head's or a handover's.
func TestSignEvidence(t *testing.T) {
	k := newKey(t)
	c, err := New(make([]byte, KeySize), k, memstore.New())
	if err != nil {
		t.Fatal(err)
	}
	pub := c.PublicKey()
	body := []byte(`{"from":"2026-10-01T00:00:00Z"}`)
	kid, sig := c.SignEvidence(body)
	if kid != KeyID(pub) || !VerifyEvidence(pub, body, sig) {
		t.Fatal("evidence signature does not verify")
	}
	if VerifyEvidence(pub, []byte(`{"from":"2026-10-02T00:00:00Z"}`), sig) || VerifyEvidence(newKey(t).Public().(ed25519.PublicKey), body, sig) || VerifyEvidence(pub, body, "!!") {
		t.Fatal("evidence signature verifies what it does not cover")
	}
	// Domain separation: a head's signature is not an evidence signature, and
	// the reverse.
	h, _ := c.Head(t.Context())
	if VerifyEvidence(pub, headMsg(h.LastID, nil), h.Sig) {
		t.Fatal("a head signature passed as evidence")
	}
	if VerifyHead(pub, SignedHead{LastID: 0, Head: "", Sig: sig}) {
		t.Fatal("an evidence signature passed as a head")
	}
}
