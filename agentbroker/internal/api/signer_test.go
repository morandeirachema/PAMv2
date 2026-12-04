package api_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

type headResponse struct {
	Head      auditchain.SignedHead `json:"head"`
	PublicKey string                `json:"public_key"`
	Lineage   []struct {
		Name      string `json:"name"`
		KID       string `json:"kid"`
		PublicKey string `json:"public_key"`
		FromID    int64  `json:"from_id"`
		Handover  string `json:"handover_sig"`
	} `json:"lineage"`
}

func pubOf(t *testing.T, hexKey string) ed25519.PublicKey {
	t.Helper()
	b, err := hex.DecodeString(hexKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatalf("bad public key %q", hexKey)
	}
	return ed25519.PublicKey(b)
}

// TestSignerRotation: the head before and after a rotation is signed by the
// key the lineage names at that point; the chain row carries the handover
// signed by the old key; verification is ok across it; another replica over
// the same store signs its next head with the new key; an approver is 403.
func TestSignerRotation(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	var approver struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "olga", "role": "approver"}, &approver), 201)

	// A few chain rows first, so the head is not genesis.
	sid := h.initialize(h.botKey)
	h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})

	var before headResponse
	h.want(h.do("GET", "/api/audit/head", adminKey, nil, &before), 200)
	pub0 := pubOf(t, before.PublicKey)
	if !auditchain.VerifyHead(pub0, before.Head) || before.Head.KID != auditchain.KeyID(pub0) {
		t.Fatal("head before rotation does not verify against the advertised key")
	}
	if len(before.Lineage) != 1 || before.Lineage[0].FromID != 0 || before.Lineage[0].PublicKey != before.PublicKey {
		t.Fatalf("lineage before rotation: %+v", before.Lineage)
	}

	h.want(h.do("POST", "/api/audit/signer/rotate", approver.Token, nil, nil), 403)

	var rot struct {
		KID       string `json:"kid"`
		PublicKey string `json:"public_key"`
		FromID    int64  `json:"from_id"`
	}
	h.want(h.do("POST", "/api/audit/signer/rotate", adminKey, nil, &rot), 200)
	pub1 := pubOf(t, rot.PublicKey)
	if rot.KID != auditchain.KeyID(pub1) || rot.FromID <= before.Head.LastID {
		t.Fatalf("rotation response: %+v (head was %d)", rot, before.Head.LastID)
	}

	var after headResponse
	h.want(h.do("GET", "/api/audit/head", adminKey, nil, &after), 200)
	if after.PublicKey != rot.PublicKey || after.Head.KID != rot.KID || !auditchain.VerifyHead(pub1, after.Head) {
		t.Fatal("head after rotation is not signed by the new key")
	}
	if auditchain.VerifyHead(pub0, after.Head) {
		t.Fatal("the old key still verifies the new head")
	}
	if len(after.Lineage) != 2 || after.Lineage[1].FromID != rot.FromID || after.Lineage[0].PublicKey != before.PublicKey {
		t.Fatalf("lineage after rotation: %+v", after.Lineage)
	}
	if !auditchain.VerifyHandover(pub0, pub1, after.Lineage[1].Handover) {
		t.Fatal("the handover is not endorsed by the previous signer")
	}
	if auditchain.VerifyHandover(pub1, pub0, after.Lineage[1].Handover) {
		t.Fatal("a swapped handover verifies")
	}

	// The chain row is there, HMAC-linked, and the chain still verifies.
	evs := mustChain(t, h)
	last := evs[len(evs)-1]
	if last.Action != store.ActionSignerRotated || last.Actor != "admin" || last.ID != rot.FromID {
		t.Fatalf("rotation row: %+v", last)
	}
	var ver struct {
		OK    bool  `json:"ok"`
		Count int64 `json:"count"`
	}
	h.want(h.do("GET", "/api/audit/verify", adminKey, nil, &ver), 200)
	if !ver.OK || ver.Count != int64(len(evs)) {
		t.Fatalf("verify across the rotation: %+v", ver)
	}
	// The trail names the human.
	var trail []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=20", adminKey, nil, &trail), 200)
	found := false
	for _, ev := range trail {
		if ev.Action == store.ActionSignerRotated && ev.Actor == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatal("audit.signer_rotated missing from the trail")
	}

	// A second replica over the same store signs with the new key at once.
	b := secondReplica(t, h, inventoryPolicy)
	var onB headResponse
	b.want(b.do("GET", "/api/audit/head", adminKey, nil, &onB), 200)
	if onB.PublicKey != rot.PublicKey || !auditchain.VerifyHead(pub1, onB.Head) {
		t.Fatalf("replica B did not follow the lineage: kid %s", onB.Head.KID)
	}
}
