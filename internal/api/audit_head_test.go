package api_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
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

// TestAuditHeadFollowsTheSignerLineage: the trail's head is signed by the
// signer the lineage names (PAMv2's Phase 6), the agent broker's lineage in the
// same settings and key custody, and answers that lineage; a lineage that
// cannot be read refuses the head (503) rather than sign with a stale key.
func TestAuditHeadFollowsTheSignerLineage(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	master, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(master)
	if err != nil {
		t.Fatal(err)
	}
	root := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), root, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	// A rotation, as the agent broker makes one: the new seed sealed into key
	// custody under its name, the lineage naming it.
	seedText, _ := auditchain.GenerateSignSeedText()
	next, _ := auditchain.ParseSignSeedText(seedText)
	nextPub := next.Public().(ed25519.PublicKey)
	name := auditchain.RootSignSeed + "." + auditchain.KeyID(nextPub)
	sealed, err := v.Encrypt(ctx, seedText, store.KeyMaterialAAD(name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureKeyMaterial(ctx, name, sealed); err != nil {
		t.Fatal(err)
	}
	rootPub := root.Public().(ed25519.PublicKey)
	lineage := []auditchain.LineageEntry{
		{Name: auditchain.RootSignSeed, KID: auditchain.KeyID(rootPub), PublicKey: hex.EncodeToString(rootPub)},
		{Name: name, KID: auditchain.KeyID(nextPub), PublicKey: hex.EncodeToString(nextPub), FromID: 1, Handover: trail.SignHandover(nextPub)},
	}
	raw, _ := json.Marshal(lineage)
	if err := st.PutSetting(ctx, &store.Setting{Key: auditchain.SettingSignerLineage, Value: string(raw)}); err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := api.New(st, v, resolver, nil, api.Options{AuditTrail: trail})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	status, data := do(t, srv, http.MethodGet, "/api/audit/head", testAPIKey, nil)
	var got struct {
		Head      auditchain.SignedHead     `json:"head"`
		PublicKey string                    `json:"public_key"`
		Lineage   []auditchain.LineageEntry `json:"lineage"`
	}
	if err := json.Unmarshal(data, &got); err != nil || status != http.StatusOK {
		t.Fatalf("head: %d %s %v", status, data, err)
	}
	if got.PublicKey != hex.EncodeToString(nextPub) || !auditchain.VerifyHead(nextPub, got.Head) || got.Head.KID != auditchain.KeyID(nextPub) {
		t.Fatalf("the head is not signed by the lineage's signer: %+v", got)
	}
	if keys, err := auditchain.VerifyLineage(got.Lineage); err != nil || len(keys) != 2 {
		t.Fatalf("the lineage answered does not verify from the root: %v", err)
	}

	// An unreadable lineage refuses the head once the cached read lapses.
	if err := st.PutSetting(ctx, &store.Setting{Key: auditchain.SettingSignerLineage, Value: "{"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if status, data := do(t, srv, http.MethodGet, "/api/audit/head", testAPIKey, nil); status != http.StatusServiceUnavailable {
		t.Fatalf("an unreadable lineage: want 503, got %d (%s)", status, data)
	}
}
