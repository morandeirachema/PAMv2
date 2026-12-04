package storetest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testActors (Phase 62): a parked call and a delegation keep the actors the
// session's token passed through, on every path that reads them back, as the
// bytes they were given (a JSON list, up to the 1024 bytes a token may bring);
// a row without any reads back with none.
func testActors(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	lists := []string{
		`[{"sub":"orchestrator","iss":"https://agents.example","sub_profile":"ai_agent"},{"sub":"portal"}]`,
		`[{"sub":"it's \"quoted\" ; -- x","iss":"https://a.example/ü"}]`,
		`[{"sub":"` + strings.Repeat("s", 1024-10) + `"}]`,
	}
	for i, a := range lists {
		id := string(rune('a' + i))
		p := &store.ParkedCall{CallID: "act-" + id, Agent: "bot", Owner: "olivia", KeyID: 9, Subject: "agent-key:9;user=alice", Tool: "ssh_exec",
			Args: []byte(`{}`), Approvers: []string{"sre"}, JTI: "ja-" + id, RequestedAt: now.Add(time.Duration(i) * time.Millisecond), ExpiresAt: now.Add(time.Minute),
			SessionUser: "alice", SessionUserIssuer: "https://idp.example", Actors: a}
		must(t, st.CreateParkedCall(ctx, p))
		got, err := st.GetParkedCall(ctx, p.CallID)
		must(t, err)
		if got.Actors != a || got.SessionUser != "alice" {
			t.Fatalf("parked call %d read back with actors %q, want %q", i, got.Actors, a)
		}
	}
	none := &store.ParkedCall{CallID: "act-none", Agent: "bot", Owner: "olivia", KeyID: 9, Subject: "agent-key:9", Tool: "ssh_exec",
		Args: []byte(`{}`), Approvers: []string{"sre"}, JTI: "ja-none", RequestedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Minute)}
	must(t, st.CreateParkedCall(ctx, none))
	live, err := st.ListParkedCalls(ctx, now)
	must(t, err)
	listed := map[string]string{}
	for _, p := range live {
		listed[p.CallID] = p.Actors
	}
	if listed["act-a"] != lists[0] || listed["act-b"] != lists[1] || listed["act-c"] != lists[2] || listed["act-none"] != "" {
		t.Fatalf("listed parked calls carry: %v", listed)
	}
	expired, err := st.ListExpiredParkedCalls(ctx, now.Add(time.Hour))
	must(t, err)
	gone := map[string]string{}
	for _, p := range expired {
		gone[p.CallID] = p.Actors
	}
	if gone["act-a"] != lists[0] || gone["act-none"] != "" {
		t.Fatalf("the expiry listing lost the actors: %v", gone)
	}

	root := &store.Delegation{TokenHash: "act-root", Parent: "orch", Child: "worker", Tools: []string{"ssh_exec"}, ActorChain: "orch>worker",
		RootOwner: "olivia", ExpiresAt: now.Add(time.Hour), SessionUser: "alice", SessionUserIssuer: "https://idp.example", Actors: lists[0]}
	must(t, st.CreateDelegation(ctx, root))
	plain := &store.Delegation{TokenHash: "act-plain", Parent: "orch", Child: "other", ActorChain: "orch>other", RootOwner: "olivia", ExpiresAt: now.Add(time.Hour)}
	must(t, st.CreateDelegation(ctx, plain))
	byID, err := st.GetDelegation(ctx, root.ID)
	must(t, err)
	byHash, err := st.GetDelegationByTokenHash(ctx, "act-root")
	must(t, err)
	if byID.Actors != lists[0] || byHash.Actors != lists[0] {
		t.Fatalf("delegations read back: %q and %q, want %q", byID.Actors, byHash.Actors, lists[0])
	}
	all, err := st.ListDelegations(ctx)
	must(t, err)
	seen := map[string]string{}
	for _, d := range all {
		seen[d.TokenHash] = d.Actors
	}
	if seen["act-root"] != lists[0] || seen["act-plain"] != "" {
		t.Fatalf("listed delegations: %v", seen)
	}
	swept, err := st.SweepExpiredDelegations(ctx, now.Add(2*time.Hour))
	must(t, err)
	for _, d := range swept {
		if d.TokenHash == "act-root" && d.Actors != lists[0] {
			t.Fatalf("the sweep returned the delegation with actors %q", d.Actors)
		}
	}
}
