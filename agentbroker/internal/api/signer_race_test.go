package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// racingStore lets another replica's rotation land between this one's read of
// the lineage and its swap: before the first SwapSetting it rewrites the
// stored value (a trailing space keeps it valid JSON but no longer equal).
type racingStore struct {
	*memstore.Memstore
	mu    sync.Mutex
	raced bool
}

func (r *racingStore) SwapSetting(ctx context.Context, key, old, value string) error {
	r.mu.Lock()
	if !r.raced && old != "" {
		r.raced = true
		_ = r.Memstore.PutSetting(ctx, key, old+" ")
	}
	r.mu.Unlock()
	return r.Memstore.SwapSetting(ctx, key, old, value)
}

// Gap G43: of two rotations from the same lineage exactly one is activated;
// the loser is told 409, its key never signs, and the lineage keeps every
// winner.
func TestSignerRotationRace(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	h.want(h.do("POST", "/api/audit/signer/rotate", adminKey, nil, nil), 200)
	var first headResponse
	h.want(h.do("GET", "/api/audit/head", adminKey, nil, &first), 200)
	if len(first.Lineage) != 2 {
		t.Fatalf("lineage after one rotation: %d", len(first.Lineage))
	}

	// A replica whose swap loses the race.
	rs := &racingStore{Memstore: h.st}
	b := newBrokerOver(t, h.st, inventoryPolicy)
	s, err := api.New(rs, h.vault, h.resolver, api.Options{Version: "test-race", Agents: h.verifier, Broker: b, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	loser := &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}, broker: b, vault: h.vault, verifier: h.verifier, resolver: h.resolver}
	loser.want(loser.do("POST", "/api/audit/signer/rotate", adminKey, nil, nil), http.StatusConflict)
	var after headResponse
	loser.want(loser.do("GET", "/api/audit/head", adminKey, nil, &after), 200)
	if len(after.Lineage) != 2 || after.Lineage[1].KID != first.Lineage[1].KID {
		t.Fatalf("the lost rotation changed the lineage: %+v", after.Lineage)
	}
	if after.Head.KID != first.Lineage[1].KID {
		t.Fatalf("the losing replica signs with %s, not the lineage's key %s", after.Head.KID, first.Lineage[1].KID)
	}
}

// Concurrent rotations on two replicas: every one that answered 200 is in the
// final lineage and nothing else is. (Chain verification is not asserted
// here: the test brokers each hold their own HMAC key, see newBrokerOver.)
func TestConcurrentSignerRotations(t *testing.T) {
	a := newMCPHarness(t, inventoryPolicy)
	b := secondReplica(t, a, inventoryPolicy)
	var mu sync.Mutex
	won := map[string]bool{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(h *mcpHarness) {
			defer wg.Done()
			var out struct {
				KID string `json:"kid"`
			}
			resp := h.do("POST", "/api/audit/signer/rotate", adminKey, nil, &out)
			if resp.StatusCode == 200 {
				mu.Lock()
				won[out.KID] = true
				mu.Unlock()
			} else if resp.StatusCode != http.StatusConflict {
				t.Errorf("rotate: %d", resp.StatusCode)
			}
		}([]*mcpHarness{a, b}[i%2])
	}
	wg.Wait()
	// The stored lineage is the authority; a replica's head endpoint reads it
	// through a one-second cache.
	raw, err := a.st.GetSetting(context.Background(), "signer_lineage")
	if err != nil {
		t.Fatal(err)
	}
	var lineage []struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal([]byte(raw), &lineage); err != nil {
		t.Fatal(err)
	}
	if len(lineage) != 1+len(won) {
		t.Fatalf("lineage has %d entries for %d successful rotations", len(lineage), len(won))
	}
	for _, e := range lineage[1:] {
		if !won[e.KID] {
			t.Fatalf("lineage names %s, which no rotation reported as activated", e.KID)
		}
	}
}
