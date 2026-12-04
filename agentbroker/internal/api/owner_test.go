package api_test

import "testing"

// The agent owner is stored as the user's canonical username, so the policy
// engine's exact comparisons on caller.on_behalf_of and not_agents agree with
// four-eyes and offboarding, which are case-insensitive (gap G34).
func TestOwnerStoredCanonically(t *testing.T) {
	pol := `
rules:
  - id: inv-for-carols-agents
    tool: list_targets
    when: { caller.on_behalf_of: carol }
    effect: allow
`
	h := newMCPHarness(t, pol)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "Carol", "role": "approver"}, nil), 201)
	var ag struct {
		Agent map[string]any `json:"agent"`
		Key   string         `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "cbot", "owner": "CAROL"}, &ag), 201)
	if ag.Agent["owner"] != "carol" {
		t.Fatalf("owner stored as %q", ag.Agent["owner"])
	}
	resp, _ := h.rpc(ag.Key, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	sid := resp.Header.Get("Mcp-Session-Id")
	_, out := h.rpc(ag.Key, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	sc := out["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["status"] != "executed" {
		t.Fatalf("rule on caller.on_behalf_of did not match the canonical owner: %v %v", sc["status"], sc["reason"])
	}
}
