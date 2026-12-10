package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
)

const httpSecret = "http-secret-value-1"

const httpPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: http-reads
    tool: http_call
    agents: [bot]
    when: { args.method: { in: [GET, HEAD] } }
    effect: allow
  - id: http-writes
    tool: http_call
    agents: [bot]
    when: { args.method: POST }
    effect: require_approval
    approvers: [ops]
`

// seenRequest is one request the stub API received.
type seenRequest struct {
	Method, Path, Query, Auth, ContentType, Body string
}

// stubAPI is an in-process TLS API that accepts only the vaulted bearer (or a
// token it minted itself) and records every request that reached it.
type stubAPI struct {
	mu      sync.Mutex
	seen    []seenRequest
	minted  []string
	revoked map[string]bool
	mints   int
}

func (s *stubAPI) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.seen...)
}

func (s *stubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == "/token" {
		// The client-credentials leg (Phase 27 shape): Basic client auth.
		if id, secret, ok := r.BasicAuth(); !ok || id != "crm-client" || secret != clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		s.mints++
		tok := fmt.Sprintf("minted-token-%d", s.mints)
		s.minted = append(s.minted, tok)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, tok)
		return
	}
	s.seen = append(s.seen, seenRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)})
	auth := r.Header.Get("Authorization")
	ok := auth == "Bearer "+httpSecret
	for _, m := range s.minted {
		ok = ok || (auth == "Bearer "+m && !s.revoked[m])
	}
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/v1/items/") && r.Method == "GET":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=never-forwarded")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.TrimPrefix(r.URL.Path, "/api/v1/items/"), "query": r.URL.RawQuery})
	case r.URL.Path == "/api/v1/items" && r.Method == "POST":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(body)
	case r.URL.Path == "/api/v1/echo":
		_, _ = fmt.Fprintf(w, "you sent %s", auth) // a careless API echoing the credential
	case r.URL.Path == "/api/v1/redirect":
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	case r.URL.Path == "/api/v1/big":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(strings.Repeat("y", 10000)))
	default:
		http.NotFound(w, r)
	}
}

// TestHTTPCall proves Phase 33 end to end: an http target reached only inside
// its allow list, with the vaulted credential injected and never returned; a
// request outside the list or shaped to escape it never reaches the API; a
// redirect is returned, not followed; the body is bounded and redacted.
func TestHTTPCall(t *testing.T) {
	stub := &stubAPI{revoked: map[string]bool{}}
	srv := httptest.NewTLSServer(stub)
	defer srv.Close()
	var elsewhere int
	var elsewhereMu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereMu.Lock()
		elsewhere++
		elsewhereMu.Unlock()
	}))
	defer other.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	h := newMCPHarnessWith(t, httpPolicy, func(o *api.Options) {
		o.Upstream = mcp.ClientConfig{CA: pool}
		o.HTTP = httpexec.Config{Timeout: 5 * time.Second, MaxBytes: 4096, CA: pool}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)

	// Administration: the base URL gets the gateway's scheme rule, the allow
	// list is parsed as http_call parses it, and allow belongs to http only.
	allow := []string{"GET /v1/items/*", "POST  /v1/items", "GET /v1/echo", "GET /v1/redirect", "GET /v1/big"}
	for _, bad := range []map[string]any{
		{"name": "crm", "kind": "http", "url": srv.URL + "/api"},
		{"name": "crm", "kind": "http", "url": srv.URL + "/api", "allow": []string{"FETCH /x"}},
		{"name": "crm", "kind": "http", "url": srv.URL + "/api", "allow": []string{"GET /a/../b"}},
		{"name": "crm", "kind": "http", "url": "http://" + srv.Listener.Addr().String(), "allow": allow},
		{"name": "crm", "kind": "http", "url": "https://user:pw@" + srv.Listener.Addr().String(), "allow": allow},
		{"name": "crm", "kind": "http", "url": srv.URL + "/api?x=1", "allow": allow},
		{"name": "plain", "kind": "ssh", "host": "10.0.0.1", "allow": allow},
	} {
		h.want(h.do("POST", "/api/targets", adminKey, bad, nil), 400)
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm", "kind": "http", "url": srv.URL + "/api/", "allow": allow}, &tgt), 201)
	id := int(tgt["id"].(float64))
	if tgt["url"] != srv.URL+"/api" || len(tgt["allow"].([]any)) != 5 || tgt["allow"].([]any)[1] != "POST /v1/items" {
		t.Fatalf("created: %v", tgt)
	}
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "password", "username": "x", "secret": "nope"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "header", "header_name": "Authorization", "secret": "nope"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"secret": httpSecret}, nil), 201) // bearer by default
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "bearer", "secret": "second"}, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// A second http target on the same API, with a credential but no grant for bot.
	var tgt2 map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm-2", "kind": "http", "url": srv.URL + "/api", "allow": []string{"GET /**"}}, &tgt2), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(tgt2["id"].(float64))), adminKey, map[string]any{"secret": httpSecret}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "http_call", "arguments": args})
		return callResult(t, out)
	}
	get := func(path string) map[string]any {
		t.Helper()
		return call(map[string]any{"target": "crm", "method": "GET", "path": path})
	}

	// The agent sees its http target with the allow list, and not the other.
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	targets := callResult(t, out)["result"].(map[string]any)["targets"].([]any)
	var listed map[string]any
	for _, x := range targets {
		if m := x.(map[string]any); m["name"] == "crm" {
			listed = m
		} else if m["name"] == "crm-2" {
			t.Fatal("an ungranted http target is visible")
		}
	}
	if listed == nil || listed["kind"] != "http" || len(listed["allow"].([]any)) != 5 {
		t.Fatalf("list_targets: %v", targets)
	}

	// An allowed GET: the API saw the vaulted bearer on the joined path and
	// the query, and the agent gets the body, never the credential.
	res := call(map[string]any{"target": "crm", "method": "GET", "path": "/v1/items/42", "query": "a=1&b=2"})
	r := res["result"].(map[string]any)
	if res["status"] != "executed" || r["status"].(float64) != 200 || r["body"].(map[string]any)["id"] != "42" || r["query"] != "a=1&b=2" {
		t.Fatalf("GET: %v", res)
	}
	if hdrs := r["headers"].(map[string]any); hdrs["content-type"] != "application/json" || hdrs["set-cookie"] != nil {
		t.Fatalf("headers: %v", hdrs)
	}
	seen := stub.requests()
	if len(seen) != 1 || seen[0].Path != "/api/v1/items/42" || seen[0].Query != "a=1&b=2" || seen[0].Auth != "Bearer "+httpSecret {
		t.Fatalf("API saw %+v", seen)
	}

	// Outside the allow list, though policy allows the method: refused before
	// any request, audited as http.blocked under the agent.
	for _, args := range []map[string]any{
		{"target": "crm", "method": "GET", "path": "/v1/admin"},
		{"target": "crm", "method": "GET", "path": "/v1/items"},
		{"target": "crm", "method": "GET", "path": "/v1/items/42/secrets"},
		{"target": "crm", "method": "HEAD", "path": "/v1/items/42"},
	} {
		if res := call(args); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not in the target's allow list") {
			t.Fatalf("%v: %v", args, res)
		}
	}
	// Shaped to escape the base: refused before policy, nothing sent.
	for _, path := range []string{"/v1/items/../../admin", "/v1/items/%2e%2e/%2e%2e/admin", "/v1/items/a%2Fb", "/v1/items/a%2fb",
		"//evil.example/v1/items/1", "/@evil.example/v1/items/1", "/v1/items/1?x=1", "/v1/items/1#f", "v1/items/1", "/v1/items/%252e%252e"} {
		if res := get(path); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "path") {
			t.Fatalf("%s: %v", path, res)
		}
	}
	if res := call(map[string]any{"target": "crm", "method": "TRACE", "path": "/v1/items/1"}); res["status"] != "failed" {
		t.Fatalf("TRACE: %v", res)
	}
	// What policy matches is what is sent: a path or query spelled another way
	// than the canonical form is refused before policy, naming the form to send.
	if res := get("/v1/items/%34%32"); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "canonical form: /v1/items/42") {
		t.Fatalf("encoded path: %v", res)
	}
	if res := call(map[string]any{"target": "crm", "method": "GET", "path": "/v1/items/42", "query": "b=2&a=1"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "a=1&b=2") {
		t.Fatalf("unsorted query: %v", res)
	}
	if n := len(stub.requests()); n != 1 {
		t.Fatalf("refused requests reached the API: %d", n)
	}

	// A redirect to another origin is returned, not followed: the other origin
	// never sees the request or the credential.
	res = call(map[string]any{"target": "crm", "method": "GET", "path": "/v1/redirect", "query": url.Values{"to": {other.URL + "/steal"}}.Encode()})
	r = res["result"].(map[string]any)
	if res["status"] != "executed" || r["status"].(float64) != 302 || !strings.HasPrefix(r["headers"].(map[string]any)["location"].(string), other.URL) {
		t.Fatalf("redirect: %v", res)
	}
	elsewhereMu.Lock()
	if elsewhere != 0 {
		t.Fatalf("the redirect was followed: %d requests elsewhere", elsewhere)
	}
	elsewhereMu.Unlock()

	// The response is bounded.
	r = get("/v1/big")["result"].(map[string]any)
	if r["truncated"] != true || len(r["body"].(string)) != 4096 {
		t.Fatalf("big: truncated %v, %d bytes", r["truncated"], len(r["body"].(string)))
	}

	// An API that echoes the credential cannot hand it to the agent.
	res = get("/v1/echo")
	if res["status"] != "executed" || strings.Contains(res["text"].(string), httpSecret) || !strings.Contains(res["text"].(string), "[REDACTED:credential]") {
		t.Fatalf("echo leaked: %v", res["text"])
	}

	// Policy sees the method: a POST parks for a human and reaches the API
	// only once an approver (not the owner) approves.
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"ops"}}, &bob), 201)
	before := len(stub.requests())
	res = call(map[string]any{"target": "crm", "method": "POST", "path": "/v1/items", "body": `{"name":"widget"}`})
	if res["status"] != "pending_approval" || len(stub.requests()) != before {
		t.Fatalf("POST: %v", res)
	}
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", bob.Token, nil, nil), 200)
	_, out = h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": res["resume_token"]})
	res = callResult(t, out)
	if r := res["result"].(map[string]any); res["status"] != "executed" || r["status"].(float64) != 201 || r["body"].(map[string]any)["name"] != "widget" {
		t.Fatalf("approved POST: %v", res)
	}
	if last := stub.requests()[len(stub.requests())-1]; last.Method != "POST" || last.Body != `{"name":"widget"}` || last.ContentType != "application/json" {
		t.Fatalf("API saw %+v", last)
	}
	// A body on a GET is refused before policy.
	if res := call(map[string]any{"target": "crm", "method": "GET", "path": "/v1/items/1", "body": "x"}); res["status"] != "failed" {
		t.Fatalf("GET with body: %v", res)
	}

	// The ungranted target: refused, nothing sent.
	before = len(stub.requests())
	if res := call(map[string]any{"target": "crm-2", "method": "GET", "path": "/v1/items/1"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not authorized") {
		t.Fatalf("ungranted: %v", res)
	}
	if len(stub.requests()) != before {
		t.Fatal("an ungranted target was reached")
	}

	// The record: http.blocked under the agent for each list refusal, a risk
	// signal; the credential nowhere in the trail or the chain.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	blocked := 0
	for _, e := range evs {
		d := e["detail"].(string)
		if e["action"] == "http.blocked" && e["actor"] == "bot" && strings.Contains(d, "tool:http_call") {
			blocked++
		}
		if strings.Contains(d, httpSecret) {
			t.Fatalf("credential in audit: %s", d)
		}
	}
	if blocked != 4 {
		t.Fatalf("http.blocked rows: %d", blocked)
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, httpSecret) {
			t.Fatal("credential in chain")
		}
	}
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var risk map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/risk", int(agents[0]["id"].(float64))), adminKey, nil, &risk), 200)
	// An http.blocked is a command_blocked of the one engine (PAMv2's Phase 13).
	if !strings.Contains(fmt.Sprint(risk["signals"]), "command_blocked") {
		t.Fatalf("risk: %v", risk)
	}
}

// TestHTTPCallOAuthClient: an http target with an oauth_client credential is
// reached with a minted token; the client secret travels to the token
// endpoint only; a token the API stops honouring is replaced once.
func TestHTTPCallOAuthClient(t *testing.T) {
	stub := &stubAPI{revoked: map[string]bool{}}
	srv := httptest.NewTLSServer(stub)
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	h := newMCPHarnessWith(t, httpPolicy, func(o *api.Options) {
		o.Upstream = mcp.ClientConfig{CA: pool}
		o.HTTP = httpexec.Config{Timeout: 5 * time.Second, CA: pool}
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm", "kind": "http", "url": srv.URL + "/api", "allow": []string{"GET /v1/items/*"}}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "oauth_client", "token_url": srv.URL + "/token", "client_id": "crm-client", "secret": clientSecret}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	get := func() map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "http_call", "arguments": map[string]any{"target": "crm", "method": "GET", "path": "/v1/items/7"}})
		return callResult(t, out)
	}
	if res := get(); res["status"] != "executed" || res["result"].(map[string]any)["status"].(float64) != 200 {
		t.Fatalf("first: %v", res)
	}
	// The API stops honouring the token: one 401, a fresh mint, the call succeeds.
	stub.mu.Lock()
	stub.revoked["minted-token-1"] = true
	stub.mu.Unlock()
	if res := get(); res["status"] != "executed" || res["result"].(map[string]any)["status"].(float64) != 200 {
		t.Fatalf("after revocation: %v", res)
	}
	seen := stub.requests()
	if len(seen) != 3 || seen[0].Auth != "Bearer minted-token-1" || seen[1].Auth != "Bearer minted-token-1" || seen[2].Auth != "Bearer minted-token-2" {
		t.Fatalf("API saw %+v", seen)
	}
	for _, s := range seen {
		if strings.Contains(s.Auth, clientSecret) {
			t.Fatal("the client secret reached the API")
		}
	}
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	refreshed := false
	for _, e := range evs {
		refreshed = refreshed || (e["action"] == "upstream.token_refreshed" && strings.Contains(e["detail"].(string), "tool:http_call"))
		if d := e["detail"].(string); strings.Contains(d, clientSecret) || strings.Contains(d, "minted-token") {
			t.Fatalf("secret material in audit: %s", d)
		}
	}
	if !refreshed {
		t.Fatal("the token refresh was not audited")
	}
}
