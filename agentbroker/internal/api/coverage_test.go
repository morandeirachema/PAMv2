package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// TestAdminHandlersRoundTrip covers the read and delete handlers the lifecycle
// test did not reach: get target, list/delete grants, delete credential, list/
// delete agents, list users — each with its not-found path and its audit row.
func TestAdminHandlersRoundTrip(t *testing.T) {
	h := newHarness(t)
	var tgt, cred, grant map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "t1", "host": "h"}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d", tid), adminKey, nil, &tgt), 200)
	if tgt["name"] != "t1" {
		t.Fatalf("%v", tgt)
	}
	h.want(h.do("GET", "/api/targets/999", adminKey, nil, nil), 404)
	h.want(h.do("GET", "/api/targets/abc", adminKey, nil, nil), 400)

	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "u", "secret": "s"}, &cred), 201)
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(cred["id"].(float64))), adminKey, nil, nil), 204)
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(cred["id"].(float64))), adminKey, nil, nil), 404)

	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "owner", "role": "auditor"}, nil), 201)
	var ag struct {
		Agent map[string]any `json:"agent"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "a1", "owner": "owner"}, &ag), 201)
	aid := int(ag.Agent["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "a1"}, &grant), 201)
	var grants []map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, nil, &grants), 200)
	if len(grants) != 1 || grants[0]["agent"] != "a1" {
		t.Fatalf("%v", grants)
	}
	h.want(h.do("GET", "/api/targets/999/grants", adminKey, nil, nil), 404)
	h.want(h.do("DELETE", fmt.Sprintf("/api/grants/%d", int(grant["id"].(float64))), adminKey, nil, nil), 204)
	h.want(h.do("DELETE", fmt.Sprintf("/api/grants/%d", int(grant["id"].(float64))), adminKey, nil, nil), 404)

	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	if len(agents) != 1 {
		t.Fatalf("%v", agents)
	}
	var users []map[string]any
	h.want(h.do("GET", "/api/users", adminKey, nil, &users), 200)
	if len(users) != 1 || users[0]["username"] != "owner" {
		t.Fatalf("%v", users)
	}
	h.want(h.do("DELETE", fmt.Sprintf("/api/agents/%d", aid), adminKey, nil, nil), 204)
	h.want(h.do("DELETE", fmt.Sprintf("/api/agents/%d", aid), adminKey, nil, nil), 404)
	h.want(h.do("POST", "/api/agents/999/disable", adminKey, nil, nil), 404)
	h.want(h.do("DELETE", "/api/users/999", adminKey, nil, nil), 404)

	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	seen := map[string]bool{}
	for _, e := range evs {
		seen[e["action"].(string)] = true
	}
	for _, a := range []string{"credential.delete", "grant.delete", "agent.delete"} {
		if !seen[a] {
			t.Errorf("missing audit %s", a)
		}
	}
}

// TestSplitListeners: with SplitMCP the admin handler has no /mcp and the MCP
// handler has no /api, so the two surfaces can live on different networks.
func TestSplitListeners(t *testing.T) {
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := memstore.New()
	b := newBrokerOver(t, st, inventoryPolicy)
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "t", Agents: newVerifier(st), Broker: b, SplitMCP: true, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewServer(s.Handler())
	defer admin.Close()
	mcpSrv := httptest.NewServer(s.MCPHandler())
	defer mcpSrv.Close()
	for _, c := range []struct {
		url  string
		want int
	}{
		{admin.URL + "/mcp", 404}, {mcpSrv.URL + "/api/targets", 404}, {mcpSrv.URL + "/", 404}, {admin.URL + "/healthz", 200},
	} {
		req, _ := http.NewRequest("POST", c.url, nil)
		if c.want == 200 {
			req, _ = http.NewRequest("GET", c.url, nil)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Fatalf("%s: %d want %d", c.url, resp.StatusCode, c.want)
		}
	}
	// /mcp on the MCP listener answers (401: no bearer).
	resp, _ := http.Post(mcpSrv.URL+"/mcp", "application/json", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("mcp listener: %d", resp.StatusCode)
	}
}
