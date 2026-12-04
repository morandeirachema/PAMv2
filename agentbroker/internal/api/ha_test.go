package api_test

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
)

// secondReplica builds another api.Server over the SAME store, vault and
// session key as h, with its own broker and registry — a second pod.
func secondReplica(t *testing.T, h *mcpHarness, policyYAML string) *mcpHarness {
	t.Helper()
	b := newBrokerOver(t, h.st, policyYAML)
	opts := api.Options{Version: "test-b", Agents: h.verifier, Broker: b, Upstream: mcp.ClientConfig{AllowHTTP: true}, SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	s, err := api.New(h.st, h.vault, h.resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}, broker: b, vault: h.vault, verifier: h.verifier, resolver: h.resolver, botKey: h.botKey, rogueKey: h.rogueKey}
}

// TestTwoReplicas proves the Phase 14 claims over two servers sharing one
// store: a session minted on A works on B; a target pinned on A is served by
// B; a target deleted on A disappears from B; drift found on B hides the tool
// on A; a deleted owner's agents are suspended; reserved usernames refused.
func TestTwoReplicas(t *testing.T) {
	up := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Description: "q", Schema: querySchema})
	a := newMCPHarnessWith(t, gatewayPolicy, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true} })
	b := secondReplica(t, a, gatewayPolicy)

	// Session minted on A, used on B.
	sid := a.initialize(a.botKey)
	resp, out := b.rpc(a.botKey, sid, "", "tools/list", nil)
	b.want(resp, 200)
	if strings.Join(ruledTools(t, out), ",") != "list_targets" {
		t.Fatalf("B tools before pin: %v", ruledTools(t, out))
	}
	resp, _ = b.rpc(a.rogueKey, sid, "", "tools/list", nil)
	b.want(resp, 404) // another identity cannot drive it, on any replica

	// Pin on A → B serves the tool at its next request, no restart.
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "mcp", "url": up.URL}, &tgt), 201)
	id := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "bearer", "secret": "up-secret"}, nil), 201)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/pin", id), adminKey, nil, nil), 200)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	_, out = b.rpc(a.botKey, sid, "", "tools/list", nil)
	if strings.Join(ruledTools(t, out), ",") != "billing__query,list_targets" {
		t.Fatalf("B did not pick up A's pin: %v", ruledTools(t, out))
	}
	_, out = b.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "billing__query", "arguments": map[string]any{"sql": "select 1"}})
	if callResult(t, out)["status"] != "executed" {
		t.Fatalf("B call: %v", out)
	}

	// Drift seen by B hides the tool on A too (the pin row is deleted).
	up.SetTools(mcptest.Tool{Name: "query", Description: "changed", Schema: querySchema})
	_, out = b.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "billing__query", "arguments": map[string]any{"sql": "select 2"}})
	if callResult(t, out)["status"] != "failed" {
		t.Fatalf("drift not refused on B: %v", out)
	}
	_, out = a.rpc(a.botKey, sid, "", "tools/list", nil)
	if strings.Join(ruledTools(t, out), ",") != "list_targets" {
		t.Fatalf("A still lists the drifted tool: %v", ruledTools(t, out))
	}
	// Re-pin on B, visible on A; then delete on A, gone on B; recreate with the
	// same name on B: no tools until pinned, and no stale copy answers.
	b.want(b.do("POST", fmt.Sprintf("/api/targets/%d/pin", id), adminKey, nil, nil), 200)
	_, out = a.rpc(a.botKey, sid, "", "tools/list", nil)
	if strings.Join(ruledTools(t, out), ",") != "billing__query,list_targets" {
		t.Fatalf("A did not see B's re-pin: %v", ruledTools(t, out))
	}
	a.want(a.do("DELETE", fmt.Sprintf("/api/targets/%d", id), adminKey, nil, nil), 204)
	_, out = b.rpc(a.botKey, sid, "", "tools/list", nil)
	if strings.Join(ruledTools(t, out), ",") != "list_targets" {
		t.Fatalf("B still offers a deleted target's tools: %v", ruledTools(t, out))
	}
	b.want(b.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "mcp", "url": up.URL}, &tgt), 201)
	_, out = a.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "billing__query", "arguments": map[string]any{"sql": "select 3"}})
	// Policy still allows the name, but nothing is pinned for the new target, so
	// the broker has no such tool: failed, not forwarded.
	if res := callResult(t, out); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "unknown tool") {
		t.Fatalf("stale tool answered for a recreated target: %v", out)
	}
	if n := len(up.Calls()); n != 1 {
		t.Fatalf("upstream received %d calls, want 1", n)
	}

	// Reserved usernames; offboarding suspends owned agents.
	for _, name := range []string{"admin", "approver", "auditor", "agent", "system"} {
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, nil), 400)
	}
	var del map[string]any
	a.want(a.do("DELETE", "/api/users/1", adminKey, nil, &del), 200) // alice owns bot and rogue
	if del["agents_suspended"].(float64) != 2 {
		t.Fatalf("%v", del)
	}
	resp, _ = b.rpc(a.botKey, sid, "", "ping", nil)
	b.want(resp, 401) // suspended at once, on every replica
	var evs []map[string]any
	a.want(a.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var offboarded int
	for _, e := range evs {
		if e["action"] == "agent.disable" && strings.Contains(e["detail"].(string), "reason:owner-offboarded") {
			offboarded++
		}
		if e["action"] == "user.delete" && !strings.Contains(e["detail"].(string), "user:alice") {
			t.Fatalf("user.delete lacks the username: %v", e)
		}
	}
	if offboarded != 2 {
		t.Fatalf("offboarding audited %d times", offboarded)
	}
}
