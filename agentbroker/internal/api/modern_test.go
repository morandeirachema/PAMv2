package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
)

// Phase 55 — the front door speaks MCP 2026-07-28. Every request here is in
// that revision's form unless it says otherwise: no initialize, no session,
// the version and the client in params._meta, and the headers that mirror the
// body.

// modernMsg is one request of the modern revision, before it is sent.
type modernMsg struct {
	path   string // "/mcp" unless set
	key    string // the bearer, or the X-API-Key at /admin/mcp
	method string
	params map[string]any
	client string // clientInfo.name, "modern-cli" unless set
	// meta replaces the _meta the request carries; header sets or, with "",
	// deletes a header after the mirrored ones are set.
	meta   map[string]any
	header map[string]string
}

// modern sends m and returns the status and the decoded JSON-RPC response,
// whatever the status: the revision answers its errors with a body.
func modern(h *mcpHarness, m modernMsg) (int, map[string]any) {
	h.t.Helper()
	params := map[string]any{}
	for k, v := range m.params {
		params[k] = v
	}
	client := m.client
	if client == "" {
		client = "modern-cli"
	}
	meta := mcp.RequestMetaFor(client, "1")
	if m.meta != nil {
		meta = m.meta
	}
	params["_meta"] = meta
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": m.method, "params": params})
	path := m.path
	if path == "" {
		path = "/mcp"
	}
	req, _ := http.NewRequest("POST", h.srv.URL+path, bytes.NewReader(body))
	if path == "/admin/mcp" {
		req.Header.Set("X-API-Key", m.key)
	} else {
		req.Header.Set("Authorization", "Bearer "+m.key)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.Modern)
	req.Header.Set(mcp.HeaderMethod, m.method)
	if name, ok := m.params["name"].(string); ok && m.method == "tools/call" {
		req.Header.Set(mcp.HeaderName, name)
	}
	for k, v := range m.header {
		if v == "" {
			req.Header.Del(k)
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.t.Fatalf("a modern request was given a session: %s", sid)
	}
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			h.t.Fatalf("status %d, not JSON: %s", resp.StatusCode, raw)
		}
	}
	return resp.StatusCode, out
}

// modernCall is one tools/call that must succeed at the transport, flattened.
func modernCall(h *mcpHarness, key, client, name string, args map[string]any) map[string]any {
	h.t.Helper()
	status, out := modern(h, modernMsg{key: key, client: client, method: "tools/call", params: map[string]any{"name": name, "arguments": args}})
	if status != 200 {
		h.t.Fatalf("tools/call %s: %d %v", name, status, out)
	}
	res := out["result"].(map[string]any)
	if res["resultType"] != "complete" || res["_meta"].(map[string]any)[mcp.MetaServerInfo].(map[string]any)["name"] != "pamvmcp" {
		h.t.Fatalf("a result out of the revision's form: %v", res)
	}
	return callResult(h.t, out)
}

func rpcError(t *testing.T, out map[string]any) (int, string) {
	t.Helper()
	e, _ := out["error"].(map[string]any)
	if e == nil {
		t.Fatalf("no JSON-RPC error: %v", out)
	}
	return int(e["code"].(float64)), fmt.Sprint(e["message"])
}

// runOf is the run each chain row of a call was recorded under, and the
// client it declared; every row of one call must say the same.
func runOf(t *testing.T, h *mcpHarness, callID string) (run, client string) {
	t.Helper()
	for _, ev := range mustChain(t, h) {
		if !strings.Contains(ev.Detail, "call:"+callID) {
			continue
		}
		if run != "" && (ev.SessionID != run || ev.Client != client) {
			t.Fatalf("rows of call %s disagree on their run: %q/%q and %q/%q", callID, run, client, ev.SessionID, ev.Client)
		}
		run, client = ev.SessionID, ev.Client
	}
	if run == "" {
		t.Fatalf("call %s has no rows", callID)
	}
	return run, client
}

func listedRuns(h *mcpHarness) map[string]map[string]any {
	h.t.Helper()
	var runs []map[string]any
	h.want(h.do("GET", "/api/runs", adminKey, nil, &runs), 200)
	out := map[string]map[string]any{}
	for _, r := range runs {
		out[r["session_id"].(string)] = r
	}
	return out
}

const modernPolicy = approvalPolicy + `
  - id: inv
    tool: list_targets
    effect: allow
`

// TestModernFrontDoor: a client that never sends initialize lists its tools,
// makes an allowed call, has one parked, collects it with collect_result and
// withdraws another, each request in the revision's form; the same agent's
// session of the earlier era works as it always did, beside it; and the run
// of the modern client is one run, in the record and in GET /api/runs.
func TestModernFrontDoor(t *testing.T) {
	r := newParkedRigWith(t, modernPolicy, nil)
	h := r.mcpHarness

	// Discovery: the versions (this one and the earlier ones initialize
	// negotiates), the capabilities, the instructions, and who answers.
	status, out := modern(h, modernMsg{key: h.botKey, method: "server/discover"})
	if status != 200 {
		t.Fatalf("discover: %d %v", status, out)
	}
	disc := out["result"].(map[string]any)
	if fmt.Sprint(disc["supportedVersions"]) != fmt.Sprint(mcp.AllVersions()) || disc["supportedVersions"].([]any)[0] != mcp.Modern ||
		disc["capabilities"].(map[string]any)["tools"] == nil || !strings.Contains(fmt.Sprint(disc["instructions"]), "collect_result") ||
		disc["resultType"] != "complete" || disc["cacheScope"] != "private" || disc["ttlMs"].(float64) <= 0 ||
		disc["_meta"].(map[string]any)[mcp.MetaServerInfo].(map[string]any)["version"] != "test" {
		t.Fatalf("discover: %v", disc)
	}
	status, out = modern(h, modernMsg{key: h.botKey, method: "tools/list"})
	list := out["result"].(map[string]any)
	if status != 200 || strings.Join(toolNames(out), ",") != "collect_result,list_targets,ssh_exec,withdraw_call" ||
		list["cacheScope"] != "private" || list["ttlMs"].(float64) != 0 || list["resultType"] != "complete" {
		t.Fatalf("tools/list: %d %v", status, out)
	}

	// An allowed call.
	res := modernCall(h, h.botKey, "", "list_targets", map[string]any{})
	if res["status"] != "executed" || !strings.Contains(fmt.Sprint(res["result"]), "prd") {
		t.Fatalf("list_targets: %v", res)
	}
	run, client := runOf(t, h, res["call_id"].(string))
	if !strings.HasPrefix(run, mcp.RunPrefix) || client != "modern-cli/1" {
		t.Fatalf("recorded under %q by %q", run, client)
	}

	// One parked, decided, collected.
	res = modernCall(h, h.botKey, "", "ssh_exec", map[string]any{"target": "prd", "command": "systemctl restart nginx"})
	if res["status"] != "pending_approval" || res["isError"] != false {
		t.Fatalf("park: %v", res)
	}
	token, parked := res["resume_token"].(string), res["call_id"].(string)
	if res := modernCall(h, h.botKey, "", "collect_result", map[string]any{"resume_token": token}); res["status"] != "pending_approval" {
		t.Fatalf("an undecided collection: %v", res)
	}
	h.want(h.do("POST", "/api/approvals/"+parked+"/approve", r.bob, nil, nil), 200)
	res = modernCall(h, h.botKey, "", "collect_result", map[string]any{"resume_token": token})
	if res["status"] != "executed" || res["call_id"] != parked || res["result"].(map[string]any)["output"] != "ran: systemctl restart nginx\n" {
		t.Fatalf("collect: %v", res)
	}
	// Another parked, withdrawn.
	res = modernCall(h, h.botKey, "", "ssh_exec", map[string]any{"target": "prd", "command": "reboot"})
	withdrawn := res["call_id"].(string)
	res = modernCall(h, h.botKey, "", "withdraw_call", map[string]any{"resume_token": res["resume_token"]})
	if res["status"] != "failed" || res["call_id"] != withdrawn || !strings.Contains(fmt.Sprint(res["reason"]), "withdrawn by the requesting agent") {
		t.Fatalf("withdraw: %v", res)
	}
	if cmds := strings.Join(r.ssh.Commands(), "|"); cmds != "systemctl restart nginx" {
		t.Fatalf("the host ran %q", cmds)
	}

	// One run: every row of every call this client made, the parked ones'
	// later rows included, is in it.
	for _, id := range []string{parked, withdrawn} {
		if got, c := runOf(t, h, id); got != run || c != "modern-cli/1" {
			t.Fatalf("call %s recorded under %q by %q, not the client's run %q", id, got, c, run)
		}
	}
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallExecuted, broker.ActionToolCallResumed}, " ")
	if got := r.rowsOf(parked); got != want {
		t.Fatalf("rows of the parked call:\n got %s\nwant %s", got, want)
	}
	// The same key under another client is another run.
	other := modernCall(h, h.botKey, "other-cli", "list_targets", map[string]any{})
	if got, c := runOf(t, h, other["call_id"].(string)); got == run || !strings.HasPrefix(got, mcp.RunPrefix) || c != "other-cli/1" {
		t.Fatalf("another client's call was recorded under %q by %q", got, c)
	}

	// The same agent's legacy session works as before, as a run of its own.
	sid := h.initialize(h.botKey)
	_, lout := h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	legacy := callResult(t, lout)
	if got, c := runOf(t, h, legacy["call_id"].(string)); legacy["status"] != "executed" || got != sid || c != "test-client/1" {
		t.Fatalf("the legacy call: %v under %q by %q", legacy["status"], got, c)
	}
	// A request of the session whose _meta names an earlier revision is that
	// revision's, under the session's rules.
	_, lout = h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{},
		"_meta": map[string]any{mcp.MetaProtocolVersion: "2025-06-18", mcp.MetaClientCapabilities: map[string]any{}}})
	if got, _ := runOf(t, h, callResult(t, lout)["call_id"].(string)); got != sid {
		t.Fatalf("a legacy request with an earlier revision in _meta ran under %q", got)
	}
	// A modern request carrying that session's id is served on its own, and
	// the id is no part of it.
	status, out = modern(h, modernMsg{key: h.botKey, method: "tools/list", header: map[string]string{"Mcp-Session-Id": sid}})
	if status != 200 || len(toolNames(out)) != 4 {
		t.Fatalf("a modern request with a session id: %d %v", status, out)
	}

	// GET /api/runs lists both eras, each said; the modern run is the client's.
	runs := listedRuns(h)
	m, l := runs[run], runs[sid]
	if m == nil || m["era"] != "modern" || m["agent"] != "bot" || m["client"] != "modern-cli/1" || m["executed"].(float64) != 2 {
		t.Fatalf("the modern run: %v", m)
	}
	if l == nil || l["era"] != "legacy" || l["executed"].(float64) != 2 {
		t.Fatalf("the legacy run: %v", l)
	}
	var one map[string]any
	h.want(h.do("GET", "/api/runs/"+run, adminKey, nil, &one), 200)
	rows := 0
	for _, ev := range mustChain(t, h) {
		if ev.SessionID == run {
			rows++
		}
	}
	if n := len(one["events"].([]any)); n != rows || n < 9 {
		t.Fatalf("GET /api/runs/{run} has %d events; the chain holds %d rows of the run", n, rows)
	}

	// A static key's run ends when nothing used it for the idle time: the
	// sweep forgets it, and the next call starts another.
	if n, err := api.SweepModernRuns(t.Context(), h.st, time.Now().Add(31*time.Minute)); err != nil || n != 2 {
		t.Fatalf("swept %d runs: %v", n, err)
	}
	next := modernCall(h, h.botKey, "", "list_targets", map[string]any{})
	if got, _ := runOf(t, h, next["call_id"].(string)); got == run || !strings.HasPrefix(got, mcp.RunPrefix) {
		t.Fatalf("after the idle time the client stayed in %q", got)
	}
}

// TestModernRefusals: a request the revision does not allow is refused with
// its errors, and costs nothing: no row is written, nothing is dispatched.
func TestModernRefusals(t *testing.T) {
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.AllowedOrigins = []string{"https://console.example.com"}
		o.AdminMCP = true
	})
	before := len(mustChain(t, h))
	call := map[string]any{"name": "list_targets", "arguments": map[string]any{}}
	caps := map[string]any{}
	cases := []struct {
		name   string
		m      modernMsg
		status int
		code   int
	}{
		{"version header and body disagree", modernMsg{method: "tools/call", params: call, header: map[string]string{mcp.HeaderProtocolVersion: "2025-06-18"}}, 400, mcp.CodeHeaderMismatch},
		{"no version header", modernMsg{method: "tools/call", params: call, header: map[string]string{mcp.HeaderProtocolVersion: ""}}, 400, mcp.CodeHeaderMismatch},
		{"method header and body disagree", modernMsg{method: "tools/call", params: call, header: map[string]string{mcp.HeaderMethod: "tools/list"}}, 400, mcp.CodeHeaderMismatch},
		{"no method header", modernMsg{method: "tools/list", header: map[string]string{mcp.HeaderMethod: ""}}, 400, mcp.CodeHeaderMismatch},
		{"name header and body disagree", modernMsg{method: "tools/call", params: call, header: map[string]string{mcp.HeaderName: "list_credentials"}}, 400, mcp.CodeHeaderMismatch},
		{"no name header", modernMsg{method: "tools/call", params: call, header: map[string]string{mcp.HeaderName: ""}}, 400, mcp.CodeHeaderMismatch},
		{"an unsupported version", modernMsg{method: "tools/call", params: call, meta: map[string]any{mcp.MetaProtocolVersion: "2027-01-01", mcp.MetaClientCapabilities: caps}, header: map[string]string{mcp.HeaderProtocolVersion: "2027-01-01"}}, 400, mcp.CodeUnsupportedVersion},
		{"no capabilities", modernMsg{method: "tools/call", params: call, meta: map[string]any{mcp.MetaProtocolVersion: mcp.Modern}}, 400, mcp.CodeInvalidParams},
		{"ping, which the revision removed", modernMsg{method: "ping"}, 404, mcp.CodeMethodNotFound},
		{"initialized, which it removed too", modernMsg{method: "notifications/initialized"}, 404, mcp.CodeMethodNotFound},
		{"a method nobody serves", modernMsg{method: "subscriptions/listen"}, 404, mcp.CodeMethodNotFound},
	}
	for _, tc := range cases {
		tc.m.key = h.botKey
		status, out := modern(h, tc.m)
		if status != tc.status {
			t.Fatalf("%s: status %d %v", tc.name, status, out)
		}
		if code, _ := rpcError(t, out); code != tc.code {
			t.Fatalf("%s: code %d, want %d", tc.name, code, tc.code)
		}
	}
	// The version refusal lists what is spoken, this revision first.
	_, out := modern(h, modernMsg{key: h.botKey, method: "tools/list", meta: map[string]any{mcp.MetaProtocolVersion: "2027-01-01", mcp.MetaClientCapabilities: caps}, header: map[string]string{mcp.HeaderProtocolVersion: "2027-01-01"}})
	data := out["error"].(map[string]any)["data"].(map[string]any)
	if data["requested"] != "2027-01-01" || data["supported"].([]any)[0] != mcp.Modern {
		t.Fatalf("the version refusal: %v", data)
	}
	// A header that names the revision on a body without its _meta is that
	// revision's request, missing what it requires.
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.Modern)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(string(raw), fmt.Sprint(mcp.CodeInvalidParams)) {
		t.Fatalf("a modern header on a body without _meta: %d %s", resp.StatusCode, raw)
	}
	if after := len(mustChain(t, h)); after != before {
		t.Fatalf("refused requests wrote %d chain rows", after-before)
	}
	// Unauthenticated is still the opaque 401, before anything else is read.
	if status, _ := modern(h, modernMsg{key: "nope", method: "tools/list"}); status != 401 {
		t.Fatalf("a bad key: %d", status)
	}

	// Origin: none (an agent), or one allowed, passes; any other is a 403,
	// in either era, before authentication.
	for origin, want := range map[string]int{"https://console.example.com": 200, "https://console.example.com:443": 200, "https://evil.example": 403, "null": 403, "http://console.example.com": 403} {
		if status, _ := modern(h, modernMsg{key: h.botKey, method: "tools/list", header: map[string]string{"Origin": origin}}); status != want {
			t.Fatalf("modern from %s: %d, want %d", origin, status, want)
		}
	}
	for _, path := range []string{"/mcp", "/admin/mcp"} {
		req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
		req.Header.Set("Authorization", "Bearer "+h.botKey)
		req.Header.Set("Origin", "https://evil.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("a legacy initialize from elsewhere at %s: %d", path, resp.StatusCode)
		}
	}
	// A notification in the revision's form is accepted and changes nothing.
	nreq, _ := http.NewRequest("POST", h.srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`))
	nreq.Header.Set("Authorization", "Bearer "+h.botKey)
	nreq.Header.Set(mcp.HeaderProtocolVersion, mcp.Modern)
	nreq.Header.Set(mcp.HeaderMethod, "notifications/cancelled")
	resp, err = http.DefaultClient.Do(nreq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("a notification: %d", resp.StatusCode)
	}
}

// TestModernRunPerToken: the run of a client that authenticates with a token
// is the token's: every call made with one token is one run, another token is
// another run, a token without a jti is keyed by its digest, and GET
// /api/runs says so.
func TestModernRunPerToken(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	late.st = h.st
	const sub = "system:serviceaccount:agents:worker"
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "worker", "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, nil), 201)

	tokA := is.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"jti": "token-a"}})
	tokB := is.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"jti": "token-b"}})
	tokC := is.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Exp: time.Now().Add(4 * time.Minute)}) // no jti
	runWith := func(tok, client string) string {
		t.Helper()
		res := modernCall(h, tok, client, "list_targets", map[string]any{})
		if res["status"] != "executed" {
			t.Fatalf("call: %v", res)
		}
		run, _ := runOf(t, h, res["call_id"].(string))
		return run
	}
	a1, a2, a3 := runWith(tokA, ""), runWith(tokA, ""), runWith(tokA, "another-cli")
	b1, c1, c2 := runWith(tokB, ""), runWith(tokC, ""), runWith(tokC, "")
	if a1 != a2 || a1 != a3 {
		t.Fatalf("one token, %q %q %q: not one run (the client does not split a token's run)", a1, a2, a3)
	}
	if b1 == a1 || c1 != c2 || c1 == a1 || c1 == b1 {
		t.Fatalf("runs: a %q, b %q, c %q %q", a1, b1, c1, c2)
	}
	for _, r := range []string{a1, b1, c1} {
		if !strings.HasPrefix(r, mcp.RunPrefix) || strings.Contains(r, "token-") || strings.Contains(r, tokC) {
			t.Fatalf("a run named %q", r)
		}
	}
	runs := listedRuns(h)
	if runs[a1]["executed"].(float64) != 3 || runs[b1]["executed"].(float64) != 1 || runs[c1]["executed"].(float64) != 2 || runs[a1]["era"] != "modern" {
		t.Fatalf("runs listed: %v", runs)
	}
	// A run is named alike by every replica: the name is the token's, under
	// the shared key, and not this replica's memory.
	twin, err := api.New(h.st, h.vault, h.resolver, api.Options{Version: "test", Agents: agentid.Chain(h.verifier, agentid.NewJWTVerifier(get, late)), Broker: newBrokerOver(t, h.st, inventoryPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef"), Issuers: get})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(twin.Handler())
	t.Cleanup(srv.Close)
	h2 := &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}}
	res := modernCall(h2, tokA, "", "list_targets", map[string]any{})
	if got, _ := runOf(t, h, res["call_id"].(string)); got != a1 {
		t.Fatalf("another replica named token a's run %q, not %q", got, a1)
	}
}

// TestModernGateway: the gateway fronts an upstream that speaks only
// 2026-07-28 and one that speaks only 2025-11-25, to clients of either era;
// an argument the upstream's schema mirrors into a header must be in that
// header at the front door, and the gateway mirrors it on to the upstream.
func TestModernGateway(t *testing.T) {
	regionSchema := map[string]any{"type": "object", "properties": map[string]any{
		"sql":    map[string]any{"type": "string"},
		"region": map[string]any{"type": "string", "x-mcp-header": "Region"},
	}, "required": []any{"sql"}}
	modernUp := mcptest.Start(t, "up-modern", mcptest.Tool{Name: "query", Description: "Run a read-only SQL query", Schema: regionSchema})
	modernUp.OnlyModern()
	legacyUp := mcptest.Start(t, "up-legacy", mcptest.Tool{Name: "query", Description: "Run a read-only SQL query", Schema: querySchema})
	legacyUp.OnlyLegacy("2025-11-25")
	pol := `
rules:
  - id: new-reads
    tool: newdb__query
    agents: [bot]
    effect: allow
  - id: old-reads
    tool: olddb__query
    agents: [bot]
    effect: allow
`
	h := newMCPHarnessWith(t, pol, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true} })
	for name, up := range map[string]*mcptest.Server{"newdb": modernUp, "olddb": legacyUp} {
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "kind": "mcp", "url": up.URL}, &tgt), 201)
		id := int(tgt["id"].(float64))
		secret := map[string]string{"newdb": "up-modern", "olddb": "up-legacy"}[name]
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "bearer", "secret": secret}, nil), 201)
		var pinned map[string]any
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", id), adminKey, nil, &pinned), 200)
		if len(pinned["pinned"].([]any)) != 1 {
			t.Fatalf("pinning %s: %v", name, pinned)
		}
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	}
	args := map[string]any{"sql": "select 1", "region": "eu-west"}
	// A modern client, through to both.
	for _, tool := range []string{"newdb__query", "olddb__query"} {
		a := map[string]any{"sql": "select 1"}
		hdr := map[string]string{}
		if tool == "newdb__query" {
			a, hdr = args, map[string]string{"Mcp-Param-Region": "eu-west"}
		}
		status, out := modern(h, modernMsg{key: h.botKey, method: "tools/call", params: map[string]any{"name": tool, "arguments": a}, header: hdr})
		if status != 200 {
			t.Fatalf("%s: %d %v", tool, status, out)
		}
		if res := callResult(t, out); res["status"] != "executed" || !strings.Contains(fmt.Sprint(res["result"]), "echo:") {
			t.Fatalf("%s: %v", tool, res)
		}
	}
	// The header the schema asks for is required, and must say what the
	// argument says.
	for name, hdr := range map[string]map[string]string{"missing": {}, "different": {"Mcp-Param-Region": "us-east"}} {
		before := len(modernUp.Calls())
		status, out := modern(h, modernMsg{key: h.botKey, method: "tools/call", params: map[string]any{"name": "newdb__query", "arguments": args}, header: hdr})
		if code, _ := rpcError(t, out); status != 400 || code != mcp.CodeHeaderMismatch || len(modernUp.Calls()) != before {
			t.Fatalf("the Region header %s: %d %v", name, status, out)
		}
	}
	// A client of the earlier era, through to both, with no such header.
	sid := h.initialize(h.botKey)
	for tool, a := range map[string]map[string]any{"newdb__query": args, "olddb__query": {"sql": "select 1"}} {
		_, out := h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": tool, "arguments": a})
		if res := callResult(t, out); res["status"] != "executed" {
			t.Fatalf("legacy client, %s: %v", tool, res)
		}
	}
	// Each upstream was spoken to in its own era: the modern one never saw an
	// initialize or a session, and every call carried the mirrored header;
	// the legacy one saw its version on every request after initialize.
	for _, s := range modernUp.Seen() {
		if s.Method == "initialize" || !s.Modern || s.Header.Get("Mcp-Session-Id") != "" {
			t.Fatalf("the modern upstream got %+v", s)
		}
		if s.Method == "tools/call" && s.Header.Get("Mcp-Param-Region") != "eu-west" {
			t.Fatalf("the gateway did not mirror the region: %v", s.Header)
		}
	}
	inits := 0
	for _, s := range legacyUp.Seen() {
		switch {
		case s.Method == "initialize":
			inits++
		case s.Method == "server/discover":
		case s.Header.Get(mcp.HeaderProtocolVersion) != "2025-11-25":
			t.Fatalf("the legacy upstream got %s under %q", s.Method, s.Header.Get(mcp.HeaderProtocolVersion))
		}
	}
	if inits < 3 || len(modernUp.Calls()) != 2 || len(legacyUp.Calls()) != 2 {
		t.Fatalf("initializes %d, modern calls %d, legacy calls %d", inits, len(modernUp.Calls()), len(legacyUp.Calls()))
	}
	// Drift works as in the earlier era: a changed tool is refused and hidden.
	modernUp.SetTools(mcptest.Tool{Name: "query", Description: "Run ANY SQL", Schema: regionSchema})
	status, out := modern(h, modernMsg{key: h.botKey, method: "tools/call", params: map[string]any{"name": "newdb__query", "arguments": args}, header: map[string]string{"Mcp-Param-Region": "eu-west"}})
	if res := callResult(t, out); status != 200 || res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "re-pin") {
		t.Fatalf("a drifted modern upstream: %d %v", status, res)
	}
}

// TestModernAdminSurface: a human's assistant of the modern revision reads
// through /admin/mcp too, with no session, and sees runs of both eras.
func TestModernAdminSurface(t *testing.T) {
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) { o.AdminMCP = true })
	modernCall(h, h.botKey, "", "list_targets", map[string]any{})
	h.initialize(h.botKey)
	status, out := modern(h, modernMsg{path: "/admin/mcp", key: adminKey, method: "server/discover"})
	if status != 200 || out["result"].(map[string]any)["_meta"].(map[string]any)[mcp.MetaServerInfo].(map[string]any)["name"] != "pamvmcp-admin" {
		t.Fatalf("discover: %d %v", status, out)
	}
	status, out = modern(h, modernMsg{path: "/admin/mcp", key: adminKey, method: "tools/call", params: map[string]any{"name": "pam___list_runs", "arguments": map[string]any{}}})
	if status != 200 {
		t.Fatalf("list_runs: %d %v", status, out)
	}
	text := out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"era":"modern"`) {
		t.Fatalf("list_runs: %s", text)
	}
	evs, err := h.st.ListAudit(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if ev.Action == api.ActionAdminMCPToolCall && strings.Contains(ev.Detail, `client:"modern-cli/1"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("the assistant's call is not on record with the client it declared")
	}
	if status, out := modern(h, modernMsg{path: "/admin/mcp", key: adminKey, method: "ping"}); status != 404 {
		t.Fatalf("ping at the admin surface: %d %v", status, out)
	}
}

// TestModernRunPerDelegation: a delegated bearer's run is its delegation's,
// whatever client it declares, and another delegation is another run.
func TestModernRunPerDelegation(t *testing.T) {
	r := newDelegationRig(t)
	h := r.mcpHarness
	first, _ := r.delegate(r.keys["orch"], "worker", 10, "list_targets")
	second, _ := r.delegate(r.keys["orch"], "worker", 10, "list_targets")
	runWith := func(bearer, client string) string {
		t.Helper()
		res := modernCall(h, bearer, client, "list_targets", map[string]any{})
		if res["status"] != "executed" {
			t.Fatalf("call: %v", res)
		}
		run, _ := runOf(t, h, res["call_id"].(string))
		return run
	}
	a, b, c := runWith(first, ""), runWith(first, "another-cli"), runWith(second, "")
	if a != b || a == c || !strings.HasPrefix(a, mcp.RunPrefix) || !strings.HasPrefix(c, mcp.RunPrefix) {
		t.Fatalf("delegated runs: first %q %q, second %q", a, b, c)
	}
	if own := runWith(r.keys["worker"], ""); own == a || own == c {
		t.Fatalf("the worker's own key shares a delegation's run %q", own)
	}
}

// TestModernEdges: an initialize is served by the earlier era's rules even
// when it carries the modern _meta; a token whose jti is not a string is
// accepted and named by its digest; a 2026-07-28 header on an initialize says
// how that revision is spoken.
func TestModernEdges(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	late.st = h.st
	resp, out := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-11-25", "_meta": mcp.RequestMetaFor("hybrid", "1")})
	if resp.StatusCode != 200 || resp.Header.Get("Mcp-Session-Id") == "" || out["result"].(map[string]any)["protocolVersion"] != "2025-11-25" {
		t.Fatalf("an initialize with a modern _meta: %d %v", resp.StatusCode, out)
	}
	resp, _ = h.rpc(h.botKey, "", mcp.Modern, "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 400 || !strings.Contains(string(raw), "without initialize") {
		t.Fatalf("an initialize under the modern header: %d %s", resp.StatusCode, raw)
	}
	const sub = "system:serviceaccount:agents:numbered"
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "numbered", "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, nil), 201)
	tok := is.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"jti": 12345}})
	r1 := modernCall(h, tok, "", "list_targets", map[string]any{})
	r2 := modernCall(h, tok, "", "list_targets", map[string]any{})
	if r1["status"] != "executed" {
		t.Fatalf("a token with a numeric jti: %v", r1)
	}
	if a, _ := runOf(t, h, r1["call_id"].(string)); a != func() string { b, _ := runOf(t, h, r2["call_id"].(string)); return b }() {
		t.Fatal("one token, two runs")
	}
}

// TestModernScopes: a scoped token is held to its scopes in the modern
// revision as in the earlier one, before anything is dispatched or chained;
// discovery needs no particular scope.
func TestModernScopes(t *testing.T) {
	const resource = "https://pam.example.com/mcp"
	scoped := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: scoped.URL, JWKSURL: scoped.JWKSURL(), Audience: "pamvmcp"}})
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
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "oauth-bot", "owner": "alice", "identity": map[string]any{"issuer": scoped.URL, "subject": "client-1"}}, nil), 201)
	inv := scoped.Token(t, "ES256", jwtidtest.Claims{Sub: "client-1", Aud: []string{"pamvmcp", resource}, Extra: map[string]any{"scope": "pam:inventory"}})
	none := scoped.Token(t, "ES256", jwtidtest.Claims{Sub: "client-1", Aud: []string{"pamvmcp", resource}, Extra: map[string]any{"scope": ""}})
	if status, out := modern(h, modernMsg{key: inv, method: "server/discover"}); status != 200 {
		t.Fatalf("discover with an inventory scope: %d %v", status, out)
	}
	if status, _ := modern(h, modernMsg{key: none, method: "tools/list"}); status != 403 {
		t.Fatalf("tools/list with no scope: %d", status)
	}
	before := len(mustChain(t, h))
	status, out := modern(h, modernMsg{key: inv, method: "tools/call", params: map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web-01", "command": "uptime"}}})
	if code, msg := rpcError(t, out); status != 403 || code != api.CodeInsufficientScope || !strings.Contains(msg, "pam:tools") {
		t.Fatalf("a tool call with only the inventory scope: %d %v", status, out)
	}
	if after := len(mustChain(t, h)); after != before {
		t.Fatalf("a scope refusal wrote %d chain rows", after-before)
	}
	if res := modernCall(h, inv, "", "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("list_targets with the inventory scope: %v", res)
	}
}
