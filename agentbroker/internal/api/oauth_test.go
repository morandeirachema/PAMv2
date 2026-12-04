package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// Phase 28: PAMvMCP as an OAuth 2.1 protected resource. The metadata names the
// resource and its authorization servers; every 401 points at it; a token must
// name the resource; a scoped token is held to its scopes before anything is
// dispatched, chained or counted; static keys and scope-ignoring issuers are
// untouched.
func TestOAuthProtectedResource(t *testing.T) {
	const resource = "https://pam.example.com/mcp"
	const metaURL = "https://pam.example.com/.well-known/oauth-protected-resource/mcp"
	scoped := jwtidtest.New(t, "pamvmcp")
	attested := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{
		{Issuer: scoped.URL, JWKSURL: scoped.JWKSURL(), Audience: "pamvmcp"},
		{Issuer: attested.URL, JWKSURL: attested.JWKSURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore},
	})
	if err != nil {
		t.Fatal(err)
	}
	jv.RequireAudience(resource)
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	pol := `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
`
	h := newMCPHarnessWith(t, pol, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.OAuthResource = resource
	})
	late.st = h.st
	for _, a := range []struct{ name, iss, sub string }{{"oauth-bot", scoped.URL, "client-1"}, {"pod-bot", attested.URL, "system:serviceaccount:agents:pod"}} {
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": a.name, "owner": "alice", "identity": map[string]any{"issuer": a.iss, "subject": a.sub}}, nil), 201)
	}
	aud := []string{"pamvmcp", resource}
	token := func(scope string) string {
		c := jwtidtest.Claims{Sub: "client-1", Aud: aud}
		if scope != "" {
			c.Extra = map[string]any{"scope": scope}
		}
		return scoped.Token(t, "ES256", c)
	}

	// The metadata document, at the RFC 9728 path with and without the
	// resource's path, cacheable, unauthenticated.
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		resp, err := http.Get(h.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		var md struct {
			Resource string   `json:"resource"`
			AS       []string `json:"authorization_servers"`
			Methods  []string `json:"bearer_methods_supported"`
			Scopes   []string `json:"scopes_supported"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&md)
		resp.Body.Close()
		if resp.StatusCode != 200 || md.Resource != resource || len(md.AS) != 2 || strings.Join(md.Scopes, " ") != "pam:inventory pam:tools" ||
			strings.Join(md.Methods, ",") != "header" || !strings.Contains(resp.Header.Get("Cache-Control"), "max-age") {
			t.Fatalf("%s: %d %+v", p, resp.StatusCode, md)
		}
	}
	// Without a resource the document does not exist.
	plain := newMCPHarness(t, pol)
	if resp, _ := http.Get(plain.srv.URL + "/.well-known/oauth-protected-resource"); resp.StatusCode != 404 {
		t.Fatalf("metadata without a resource: %d", resp.StatusCode)
	}

	// Every 401 names the metadata; a token for another resource is a 401.
	for name, bearer := range map[string]string{
		"no bearer":            "",
		"unknown key":          "not-a-key",
		"issuer audience only": scoped.Token(t, "RS256", jwtidtest.Claims{Sub: "client-1", Extra: map[string]any{"scope": "pam:tools"}}),
		"other resource":       scoped.Token(t, "RS256", jwtidtest.Claims{Sub: "client-1", Aud: []string{"pamvmcp", "https://other.example/mcp"}}),
	} {
		resp, _ := h.rpc(bearer, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
		if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `resource_metadata="`+metaURL+`"`) {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}

	// pam:inventory opens a session, lists, and runs the listings.
	inv := token("pam:inventory")
	resp, _ := h.rpc(inv, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")
	if _, out := h.rpc(inv, sid, "2025-06-18", "tools/list", nil); out == nil {
		t.Fatal("tools/list refused under pam:inventory")
	}
	_, out := h.rpc(inv, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if sc := callResult(t, out); sc["status"] != "denied" && sc["status"] != "executed" {
		t.Fatalf("list_targets under pam:inventory: %v", sc)
	}
	chainBefore := len(mustChain(t, h))

	// An action is 403 insufficient_scope: nothing chained, one trail row a minute.
	for i := 0; i < 2; i++ {
		resp, _ = h.rpc(inv, sid, "2025-06-18", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}})
		wantScopeRefusal(t, resp, "pam:tools", metaURL)
	}
	resp, _ = h.rpc(inv, sid, "2025-06-18", "broker/resume", map[string]any{"token": "x"})
	wantScopeRefusal(t, resp, "pam:tools", metaURL)
	// The two tools over a parked call are held to the scope their methods are
	// (Phase 45), though no rule governs them.
	for _, name := range []string{"collect_result", "withdraw_call"} {
		resp, _ = h.rpc(inv, sid, "2025-06-18", "tools/call", map[string]any{"name": name, "arguments": map[string]any{"resume_token": "x"}})
		wantScopeRefusal(t, resp, "pam:tools", metaURL)
	}
	if n := len(mustChain(t, h)); n != chainBefore {
		t.Fatalf("a scope refusal reached the chain: %d -> %d rows", chainBefore, n)
	}
	if n := countTrail(t, h.st, "oauth-bot", api.ActionInsufficientScope, ""); n != 1 {
		t.Fatalf("insufficient_scope rows: %d, want 1 (throttled per minute)", n)
	}

	// A batch with one out-of-scope item is refused whole, as an array.
	body, _ := json.Marshal([]map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "list_targets", "arguments": map[string]any{}}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}}},
	})
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+inv)
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	bresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(bresp.Body)
	bresp.Body.Close()
	var arr []map[string]any
	if bresp.StatusCode != 403 || json.Unmarshal(raw, &arr) != nil || len(arr) != 1 {
		t.Fatalf("batch: %d %s", bresp.StatusCode, raw)
	}

	// Both scopes reach the broker: the implicit deny is a policy verdict, chained.
	both := token("pam:inventory pam:tools")
	resp, _ = h.rpc(both, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	sid2 := resp.Header.Get("Mcp-Session-Id")
	_, out = h.rpc(both, sid2, "2025-06-18", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}})
	if sc := callResult(t, out); sc["status"] != "denied" {
		t.Fatalf("pam:tools should reach policy: %v", sc)
	}
	// ...and reaches the two tools: the answer is theirs (no such token), not a scope refusal.
	_, out = h.rpc(both, sid2, "2025-06-18", "tools/call", map[string]any{"name": "collect_result", "arguments": map[string]any{"resume_token": "x"}})
	if sc := callResult(t, out); sc["status"] != "failed" || sc["isError"] != true || !strings.Contains(sc["reason"].(string), "resume_token") {
		t.Fatalf("collect_result under pam:tools: %v", sc)
	}
	// A token with no scope from an enforcing issuer may do nothing, not even open a session.
	resp, _ = h.rpc(token(""), "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	wantScopeRefusal(t, resp, "pam:inventory", metaURL)

	// A scope-ignoring issuer's attested token is not gated.
	pod := attested.Token(t, "EdDSA", jwtidtest.Claims{Sub: "system:serviceaccount:agents:pod", Aud: aud})
	resp, _ = h.rpc(pod, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 200)
	_, out = h.rpc(pod, resp.Header.Get("Mcp-Session-Id"), "2025-06-18", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}})
	if sc := callResult(t, out); sc["status"] != "denied" {
		t.Fatalf("ignore issuer gated: %v", sc)
	}
	// A static key is untouched by all of it.
	bsid := h.initialize(h.botKey)
	_, out = h.rpc(h.botKey, bsid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if sc := callResult(t, out); sc["status"] != "executed" {
		t.Fatalf("static key: %v", sc)
	}
}

func wantScopeRefusal(t *testing.T, resp *http.Response, scope, metaURL string) {
	t.Helper()
	www := resp.Header.Get("WWW-Authenticate")
	raw, _ := io.ReadAll(resp.Body)
	var rpc struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &rpc)
	if resp.StatusCode != 403 || !strings.Contains(www, `error="insufficient_scope"`) || !strings.Contains(www, `scope="`+scope+`"`) ||
		!strings.Contains(www, `resource_metadata="`+metaURL+`"`) || rpc.Error.Code != api.CodeInsufficientScope {
		t.Fatalf("want 403 insufficient_scope %s: %d %q %s", scope, resp.StatusCode, www, raw)
	}
}

// TestScopeRefusalNamesTheRefusedRequest (gap G54): in a batch whose first item
// the token may make and whose second it may not, the trail row names the
// method that was refused, not the one that happened to come first.
func TestScopeRefusalNamesTheRefusedRequest(t *testing.T) {
	const resource = "https://pam.example.com/mcp"
	iss := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: iss.URL, JWKSURL: iss.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	jv.RequireAudience(resource)
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.OAuthResource = resource
	})
	late.st = h.st
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "oauth-bot", "owner": "alice", "identity": map[string]any{"issuer": iss.URL, "subject": "client-1"}}, nil), 201)
	inv := iss.Token(t, "ES256", jwtidtest.Claims{Sub: "client-1", Aud: []string{"pamvmcp", resource}, Extra: map[string]any{"scope": "pam:inventory"}})
	resp, _ := h.rpc(inv, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")

	body, _ := json.Marshal([]map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}}},
	})
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+inv)
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	bresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bresp.Body.Close()
	if bresp.StatusCode != 403 {
		t.Fatalf("batch: %d", bresp.StatusCode)
	}
	if n := countTrail(t, h.st, "oauth-bot", api.ActionInsufficientScope, `method:"tools/call" scope:"pam:tools"`); n != 1 {
		evs, _ := h.st.ListAudit(context.Background(), 10)
		t.Fatalf("the row must name the refused method beside its tool; newest rows: %+v", evs[:2])
	}
	if n := countTrail(t, h.st, "oauth-bot", api.ActionInsufficientScope, `tool:"ssh_exec"`); n != 1 {
		t.Fatalf("the row must name the refused tool: %d", n)
	}
}
