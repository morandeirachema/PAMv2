package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// mustAudit returns the primary trail, newest first.
func mustAudit(t *testing.T, h *mcpHarness) []store.AuditEvent {
	t.Helper()
	evs, err := h.st.ListAudit(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// Phase 20 — policy simulation, end to end over the real stack: recorded calls
// (allowed and denied) are replayed through a candidate policy and exactly the
// verdicts that would change are reported; a what-if evaluation answers under
// the live rules without running, chaining or counting anything; a broken
// candidate is refused and the live engine is untouched.
func TestPolicySimulation(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)

	// Record: bot lists targets twice (allowed by `inv`), rogue is denied
	// list_credentials (no rule admits it) — two allow rows and one deny row,
	// each with its arguments stored by digest.
	sid := h.initialize(h.botKey)
	for i := 0; i < 2; i++ {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
		if callResult(t, out)["status"] != "executed" {
			t.Fatalf("list_targets: %v", out)
		}
	}
	rsid := h.initialize(h.rogueKey)
	_, out := h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	if callResult(t, out)["status"] != "denied" {
		t.Fatalf("rogue list_credentials: %v", out)
	}
	chainBefore := len(mustChain(t, h))
	auditBefore := len(mustAudit(t, h))

	// Evaluate: the live verdict for a would-be call, nothing chained.
	var v map[string]any
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "rogue", "tool": "list_targets", "args": map[string]any{}}, &v), 200)
	if v["effect"] != "allow" || v["rule_id"] != "inv" {
		t.Fatalf("evaluate: %v", v)
	}
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "rogue", "tool": "list_credentials", "args": map[string]any{"target": "web-01"}}, &v), 200)
	if v["effect"] != "deny" || v["rule_id"] != "" {
		t.Fatalf("evaluate deny: %v", v)
	}
	// The schema gate runs before policy, as in the broker: a mistyped argument
	// is `refused`, never a policy effect.
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "bot", "tool": "list_credentials", "args": map[string]any{"target": 7}}, &v), 200)
	if v["effect"] != "refused" {
		t.Fatalf("evaluate refused: %v", v)
	}
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "nobody", "tool": "list_targets"}, nil), 404)
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "bot", "tool": "bad name"}, nil), 400)
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "bot", "tool": "list_targets", "args": map[string]any{"x": strings.Repeat("y", 20000)}}, nil), 400)
	if n := len(mustChain(t, h)); n != chainBefore {
		t.Fatalf("evaluate wrote %d chain rows", n-chainBefore)
	}
	if n, _ := h.st.CountChainActions(t.Context(), "rogue", []string{broker.ActionToolCallRequested, broker.ActionToolCallDenied}, time.Now().Add(-time.Hour)); n != 1 {
		t.Fatalf("evaluate changed rogue's counted calls: %d", n)
	}
	audit := mustAudit(t, h)
	if len(audit) <= auditBefore || audit[0].Action != "policy.evaluated" || !strings.Contains(audit[0].Detail, `agent:"bot"`) {
		t.Fatalf("evaluate not audited under the human: %+v", audit[0])
	}

	// Simulate: a candidate that drops the `inv` rule newly denies exactly the
	// two recorded bot calls; its unmatched rule is reported; the rogue denial
	// is unchanged.
	candidate := "rules:\n  - id: creds\n    tool: list_credentials\n    agents: [bot]\n    effect: allow\n  - id: never-used\n    tool: db_query\n    effect: deny\n"
	var sim struct {
		Rows, Skipped, Changed int
		Changes                []map[string]any
		UnmatchedRules         []string `json:"unmatched_rules"`
	}
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": candidate}, &sim), 200)
	if sim.Rows != 3 || sim.Skipped != 0 || sim.Changed != 2 || len(sim.Changes) != 2 {
		t.Fatalf("simulate: %+v", sim)
	}
	for _, c := range sim.Changes {
		from, to := c["from"].(map[string]any), c["to"].(map[string]any)
		if c["agent"] != "bot" || c["tool"] != "list_targets" || from["effect"] != "allow" || from["rule_id"] != "inv" || to["effect"] != "deny" || c["call_id"] == "" {
			t.Fatalf("change: %v", c)
		}
	}
	if strings.Join(sim.UnmatchedRules, ",") != "creds,never-used" {
		t.Fatalf("unmatched: %v", sim.UnmatchedRules)
	}
	// A candidate that loosens: rogue's denied call would now be allowed.
	loose := "rules:\n  - id: all\n    effect: allow\n"
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": loose}, &sim), 200)
	if sim.Changed != 1 || sim.Changes[0]["agent"] != "rogue" || sim.Changes[0]["to"].(map[string]any)["effect"] != "allow" || len(sim.UnmatchedRules) != 0 {
		t.Fatalf("loose simulate: %+v", sim)
	}
	// `since` in the future excludes every row; `limit` bounds the replay.
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": loose, "since": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, &sim), 200)
	if sim.Rows != 0 || sim.Changed != 0 {
		t.Fatalf("since: %+v", sim)
	}
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": loose, "limit": 2}, &sim), 200)
	if sim.Rows != 2 {
		t.Fatalf("limit: %+v", sim)
	}
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": loose, "since": "yesterday"}, nil), 400)

	// A broken candidate is refused with the loader's message and the live
	// engine still decides as before.
	resp := h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": "rules:\n  - id: x\n    effect: allow\n    ttl_seconds: 9\n"}, &v)
	h.want(resp, 400)
	if !strings.Contains(v["error"].(string), "ttl_seconds") {
		t.Fatalf("loader message lost: %v", v)
	}
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": ""}, nil), 400)
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if callResult(t, out)["status"] != "executed" {
		t.Fatalf("live engine disturbed: %v", out)
	}
	if n := len(mustChain(t, h)); n != chainBefore+2 {
		t.Fatalf("simulate wrote chain rows: %d", n-chainBefore-2)
	}

	// Who may rehearse: an auditor may, an agent key may not.
	var u struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "aud", "role": "auditor"}, &u), 201)
	h.want(h.do("POST", "/api/policy/evaluate", u.Token, map[string]any{"agent": "bot", "tool": "list_targets"}, nil), 200)
	h.want(h.do("POST", "/api/policy/simulate", u.Token, map[string]any{"policy": loose}, nil), 200)
	h.want(h.do("POST", "/api/policy/evaluate", h.botKey, map[string]any{"agent": "bot", "tool": "list_targets"}, nil), 401)
	h.want(h.do("POST", "/api/policy/simulate", h.botKey, map[string]any{"policy": loose}, nil), 401)
}
