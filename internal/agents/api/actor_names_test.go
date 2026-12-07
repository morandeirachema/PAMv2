package api_test

import (
	"fmt"
	"testing"
)

// TestAnAgentCannotCarryAHumansOrTheSystemsName proves the actor of a row
// names one thing. An audit row is (actor, action, detail): nothing in it says
// whether `alice` is the approver or an agent somebody called alice, or whether
// `system` is PAMvMCP or an agent. A username is refused the reserved names; an
// agent's name was checked against its shape and nothing else, and neither was
// checked against the other kind.
func TestAnAgentCannotCarryAHumansOrTheSystemsName(t *testing.T) {
	h := newHarness(t)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver"}, nil), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver"}, nil), 201)

	for _, name := range []string{"system", "admin", "bootstrap", "anonymous", "alice"} {
		if resp := h.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "bob", "expires_in_days": 30}, nil); resp.StatusCode != 400 {
			t.Errorf("an agent named %q: status %d, want 400", name, resp.StatusCode)
		}
	}
	// The other direction: a person cannot take an agent's name, nor the name
	// the trail gives a caller nobody identified.
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "deploy-bot", "owner": "bob", "expires_in_days": 30}, nil), 201)
	for _, name := range []string{"deploy-bot", "anonymous"} {
		if resp := h.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, nil); resp.StatusCode != 400 {
			t.Errorf("a user named %q: status %d, want 400", name, resp.StatusCode)
		}
	}
	// A retired agent's name stays taken: its rows stay in the trail.
	var agent struct {
		Agent struct {
			ID int64 `json:"id"`
		} `json:"agent"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "old-bot", "owner": "bob", "expires_in_days": 30}, &agent), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/retire", agent.Agent.ID), adminKey, nil, nil), 200)
	if resp := h.do("POST", "/api/users", adminKey, map[string]any{"username": "old-bot", "role": "auditor"}, nil); resp.StatusCode != 400 {
		t.Errorf("a user named after a retired agent: status %d, want 400", resp.StatusCode)
	}
	// The contrast: ordinary names of both kinds are still made.
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "systems-bot", "owner": "alice", "expires_in_days": 30}, nil), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, nil), 201)
}
