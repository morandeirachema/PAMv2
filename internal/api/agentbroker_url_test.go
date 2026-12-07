package api_test

import (
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestMeNamesTheAgentBrokerToAPerson: /api/me names the agent broker's
// console (PAMv2's Phase 4), which the portal opens with the caller's key, to
// a person and to no one else: never to the bootstrap or the break-glass key,
// which are this program's own and must not travel, and not at all when none
// is configured.
func TestMeNamesTheAgentBrokerToAPerson(t *testing.T) {
	const console = "https://agents.example.com/"
	srv, _ := newTestServerOpts(t, nil, api.Options{AgentBrokerURL: console})
	_, ud := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "pia", "role": "auditor"})
	tok, _ := jsonMap(t, ud)["token"].(string)
	if tok == "" {
		t.Fatal("user create did not return a token")
	}
	_, pd := do(t, srv, http.MethodGet, "/api/me", tok, nil)
	if got := jsonMap(t, pd)["agent_broker_url"]; got != console {
		t.Fatalf("a person is not offered the agent broker's console: %v", got)
	}
	_, bd := do(t, srv, http.MethodGet, "/api/me", testAPIKey, nil)
	if got, ok := jsonMap(t, bd)["agent_broker_url"]; ok {
		t.Fatalf("the bootstrap key is offered the agent broker's console: %v", got)
	}

	const emergency = "emergency-key-0123456789abcdef"
	glass, _ := newTestServerBreakGlass(t, emergency, api.Options{AgentBrokerURL: console})
	_, gd := do(t, glass, http.MethodGet, "/api/me", emergency, nil)
	if m := jsonMap(t, gd); m["break_glass"] != true {
		t.Fatalf("the emergency key did not resolve as break-glass: %v", m)
	} else if got, ok := m["agent_broker_url"]; ok {
		t.Fatalf("the break-glass key is offered the agent broker's console: %v", got)
	}

	none, _ := newTestServerOpts(t, nil, api.Options{})
	_, nd := do(t, none, http.MethodGet, "/api/me", testAPIKey, nil)
	if got, ok := jsonMap(t, nd)["agent_broker_url"]; ok {
		t.Fatalf("an agent broker console nobody configured: %v", got)
	}
}
