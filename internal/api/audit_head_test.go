package api_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestAuditHeadEndpoint covers GET /api/audit/head and /api/audit/verify over
// the one trail (PAMv2's Phase 6): 501 with no trail; with one, a head signed
// by the trail's signer that the chain library verifies, and a verification of
// the trail and of the keyed chain written before it, which a floor past the
// head reports as truncated (409).
func TestAuditHeadEndpoint(t *testing.T) {
	// No trail → 501.
	srv, _ := newTestServerStore(t)
	if status, _ := do(t, srv, http.MethodGet, "/api/audit/head", testAPIKey, nil); status != http.StatusNotImplemented {
		t.Fatalf("head (no trail): want 501, got %d", status)
	}

	// The keyed chain from before, then the trail opened over the same store.
	st := memstore.New()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	st.EnableAuditChain(key)
	if err := st.AppendAudit(context.Background(), &store.AuditEvent{Actor: "alice", Action: "before.trail"}); err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	signKey := ed25519.NewKeyFromSeed(seed)
	trail, err := auditchain.New(key, signKey, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(context.Background(), st, trail); err != nil {
		t.Fatal(err)
	}
	srv2, _ := newTestServerStoreOpts(t, nil, st, api.Options{AuditTrail: trail})

	// An audited action, so the trail has a head past its opening row.
	if s, _ := do(t, srv2, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "web-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh",
	}); s != http.StatusCreated {
		t.Fatalf("create target: %d", s)
	}
	status, data := do(t, srv2, http.MethodGet, "/api/audit/head", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("head: want 200, got %d (%s)", status, data)
	}
	var got struct {
		Head      auditchain.SignedHead `json:"head"`
		PublicKey string                `json:"public_key"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(got.PublicKey)
	if err != nil || !ed25519.PublicKey(pub).Equal(signKey.Public()) {
		t.Fatalf("the published key is not the signer's: %v", err)
	}
	if got.Head.LastID < 2 || !auditchain.VerifyHead(pub, got.Head) {
		t.Fatalf("the signed head does not verify: %+v", got.Head)
	}

	status, data = do(t, srv2, http.MethodGet, "/api/audit/verify", testAPIKey, nil)
	if m := jsonMap(t, data); status != http.StatusOK || m["ok"] != true || m["trail"] == nil || m["before"] == nil {
		t.Fatalf("verify: %d %s", status, data)
	}
	if status, data = do(t, srv2, http.MethodGet, fmt.Sprintf("/api/audit/verify?min_last_id=%d", got.Head.LastID+100), testAPIKey, nil); status != http.StatusConflict {
		t.Fatalf("a floor past the head: want 409, got %d (%s)", status, data)
	}
}
