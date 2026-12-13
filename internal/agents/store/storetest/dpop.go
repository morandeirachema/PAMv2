package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// testProofs (Phase 65): an agent says whether it must prove possession and
// of which key, on every path that reads it back; a proof is spent once per
// key and identifier, also when fifty callers present it at once; and spent
// proofs are forgotten when they have expired.
func testProofs(t *testing.T, st store.Store) {
	ctx := context.Background()
	const jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
	k := &store.AgentKey{Name: "prover", Owner: "alice", TokenHash: "h-prover", DPoPRequired: true, DPoPJKT: jkt}
	must(t, st.CreateAgentKey(ctx, k))
	plain := &store.AgentKey{Name: "bearer", Owner: "alice", TokenHash: "h-bearer"}
	must(t, st.CreateAgentKey(ctx, plain))
	read := func(name string) *store.AgentKey {
		t.Helper()
		got, err := st.GetAgentKeyByName(ctx, name)
		must(t, err)
		return got
	}
	if got := read("prover"); !got.DPoPRequired || got.DPoPJKT != jkt {
		t.Fatalf("created with a proof key: %+v", got)
	}
	if got, err := st.GetAgentKeyByTokenHash(ctx, "h-prover"); err != nil || !got.DPoPRequired || got.DPoPJKT != jkt {
		t.Fatalf("by token hash: %+v %v", got, err)
	}
	if got, err := st.GetAgentKey(ctx, k.ID); err != nil || got.DPoPJKT != jkt {
		t.Fatalf("by id: %+v %v", got, err)
	}
	if got := read("bearer"); got.DPoPRequired || got.DPoPJKT != "" {
		t.Fatalf("an agent that is a bearer: %+v", got)
	}
	all, err := st.ListAgentKeys(ctx)
	must(t, err)
	for _, a := range all {
		if (a.Name == "prover") != a.DPoPRequired {
			t.Fatalf("listed: %+v", a)
		}
	}
	// Set and cleared afterwards.
	must(t, st.SetAgentKeyDPoP(ctx, plain.ID, true, jkt))
	if got := read("bearer"); !got.DPoPRequired || got.DPoPJKT != jkt {
		t.Fatalf("set: %+v", got)
	}
	must(t, st.SetAgentKeyDPoP(ctx, plain.ID, false, ""))
	if got := read("bearer"); got.DPoPRequired || got.DPoPJKT != "" {
		t.Fatalf("cleared: %+v", got)
	}
	wantErr(t, st.SetAgentKeyDPoP(ctx, 999999, true, jkt), store.ErrNotFound)

	// A parked call keeps whether the request that parked it was proven.
	now := time.Now().UTC()
	for id, proven := range map[string]bool{"p-proven": true, "p-bearer": false} {
		p := &store.ParkedCall{CallID: id, Agent: "prover", Owner: "alice", KeyID: k.ID, Subject: "agent-key:1", Tool: "ssh_exec", Args: []byte(`{}`),
			Approvers: []string{"sre"}, JTI: "j-" + id, RequestedAt: now, ExpiresAt: now.Add(time.Minute), Proven: proven}
		must(t, st.CreateParkedCall(ctx, p))
		got, err := st.GetParkedCall(ctx, id)
		must(t, err)
		if got.Proven != proven {
			t.Fatalf("parked call %s read back as proven %v", id, got.Proven)
		}
	}
	// And how (PAMv2's Phase 19): an X.509-SVID's handshake is mtls.
	mtls := &store.ParkedCall{CallID: "p-mtls", Agent: "prover", Owner: "alice", KeyID: k.ID, Subject: "agent-key:1", Tool: "ssh_exec", Args: []byte(`{}`),
		Approvers: []string{"sre"}, JTI: "j-p-mtls", RequestedAt: now, ExpiresAt: now.Add(time.Minute), Proven: true, Proof: "mtls"}
	must(t, st.CreateParkedCall(ctx, mtls))
	if got, err := st.GetParkedCall(ctx, "p-mtls"); err != nil || !got.Proven || got.Proof != "mtls" {
		t.Fatalf("a parked call proven by mtls: %+v %v", got, err)
	}
	live, err := st.ListParkedCalls(ctx, now)
	must(t, err)
	for _, p := range live {
		if p.Proven != (p.CallID == "p-proven" || p.CallID == "p-mtls") {
			t.Fatalf("listed parked call %s: proven %v", p.CallID, p.Proven)
		}
	}

	// A proof is used once, per key and identifier.
	must(t, st.SpendDPoPProof(ctx, jkt, "j-1", now.Add(time.Minute)))
	wantErr(t, st.SpendDPoPProof(ctx, jkt, "j-1", now.Add(time.Minute)), store.ErrConflict)
	must(t, st.SpendDPoPProof(ctx, jkt, "j-2", now.Add(time.Minute)))
	must(t, st.SpendDPoPProof(ctx, "another-key", "j-1", now.Add(time.Minute)))
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := st.SpendDPoPProof(ctx, jkt, "j-race", now.Add(time.Minute)); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("%d of fifty presentations of one proof were accepted", won)
	}
	// Expired proofs are forgotten; live ones stay spent.
	must(t, st.SpendDPoPProof(ctx, jkt, "j-old", now.Add(-time.Minute)))
	n, err := st.SweepDPoPProofs(ctx, now)
	must(t, err)
	if n != 1 {
		t.Fatalf("swept %d proofs, want 1", n)
	}
	must(t, st.SpendDPoPProof(ctx, jkt, "j-old", now.Add(time.Minute)))
	wantErr(t, st.SpendDPoPProof(ctx, jkt, "j-1", now.Add(time.Minute)), store.ErrConflict)
}
