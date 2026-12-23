package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// approverFor is the broker's view of a human approver in the given groups.
func approverFor(name string, groups ...string) broker.Approver {
	return broker.Approver{Name: name, Groups: append([]string{name, "approver"}, groups...)}
}

// adminRPC posts one JSON-RPC request to /admin/mcp as a human (X-API-Key).
func (h *mcpHarness) adminRPC(key, session, method string, params any) (*http.Response, map[string]any) {
	h.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest("POST", h.srv.URL+"/admin/mcp", bytes.NewReader(body))
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if resp.StatusCode != 200 {
		return resp, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatalf("bad JSON-RPC body: %s", raw)
	}
	return resp, out
}

func (h *mcpHarness) adminInit(key string) string {
	h.t.Helper()
	resp, out := h.adminRPC(key, "", "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-desktop", "version": "9"}})
	h.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		h.t.Fatalf("initialize: no session: %v", out)
	}
	if !strings.Contains(out["result"].(map[string]any)["instructions"].(string), "nothing here approves") {
		h.t.Fatalf("instructions: %v", out)
	}
	return sid
}

// adminCall runs one tool and returns (structuredContent, rpc error message).
func (h *mcpHarness) adminCall(key, sid, tool string, args map[string]any) (any, string) {
	h.t.Helper()
	resp, out := h.adminRPC(key, sid, "tools/call", map[string]any{"name": tool, "arguments": args})
	h.want(resp, 200)
	if e, ok := out["error"].(map[string]any); ok {
		return nil, e["message"].(string)
	}
	res := out["result"].(map[string]any)
	if res["isError"] != false {
		h.t.Fatalf("%s: isError set on a success: %v", tool, res)
	}
	return res["structuredContent"], ""
}

func (h *mcpHarness) adminTools(key, sid string) []string {
	h.t.Helper()
	resp, out := h.adminRPC(key, sid, "tools/list", nil)
	h.want(resp, 200)
	return toolNames(out)
}

func countTrail(t *testing.T, st interface {
	ListAudit(context.Context, int) ([]store.AuditEvent, error)
}, actor, action, contains string) int {
	t.Helper()
	evs, err := st.ListAudit(context.Background(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range evs {
		if e.Actor == actor && e.Action == action && strings.Contains(e.Detail, contains) {
			n++
		}
	}
	return n
}

const adminMCPPolicy = `
rules:
  - id: targets-need-sre
    tool: list_targets
    effect: require_approval
    approvers: [sre-oncall]
  - id: creds-need-dba
    tool: list_credentials
    effect: require_approval
    approvers: [dba-oncall]
`

func TestAdminMCPOffByDefault(t *testing.T) {
	h := newMCPHarness(t, adminMCPPolicy)
	resp, _ := h.adminRPC(adminKey, "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 404)
	// And a REST-only server (no front door) cannot be asked for it at all.
	if _, err := api.New(h.st, h.vault, h.resolver, api.Options{Version: "test", AdminMCP: true}); err == nil {
		t.Fatal("AdminMCP without the MCP front door was accepted")
	}
}

func TestAdminMCP(t *testing.T) {
	h := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) { o.AdminMCP = true; o.RatePerMin = 30 })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var sam, dave, carol struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "sam", "role": "approver", "groups": []string{"sre-oncall"}}, &sam), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dave", "role": "approver", "groups": []string{"dba-oncall"}}, &dave), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)

	// The agent parks two calls under two different approver groups.
	botSID := h.initialize(h.botKey)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"list_targets", map[string]any{}}, {"list_credentials", map[string]any{"target": "web-01"}}} {
		_, out := h.rpc(h.botKey, botSID, "2025-03-26", "tools/call", map[string]any{"name": c.tool, "arguments": c.args})
		if sc := callResult(t, out); sc["status"] != "pending_approval" {
			t.Fatalf("%s: %v", c.tool, sc)
		}
	}

	// An agent key is not a human: opaque 401, same as a wrong token.
	resp, _ := h.adminRPC(h.botKey, "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 401)
	resp, _ = h.adminRPC("", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 401)

	// sam, an approver in sre-oncall: the table shows what the role can use.
	samSID := h.adminInit(sam.Token)
	names := h.adminTools(sam.Token, samSID)
	has := func(n string) bool {
		for _, x := range names {
			if x == n {
				return true
			}
		}
		return false
	}
	if !has("pam___list_approvals") || !has("pam___list_targets") || !has("pam___killswitch") || has("pam___list_agents") {
		t.Fatalf("approver's tools: %v", names)
	}
	// Calling a tool the role cannot use is refused and recorded.
	if _, msg := h.adminCall(sam.Token, samSID, "pam___list_agents", nil); !strings.Contains(msg, "requires manage_agents") {
		t.Fatalf("list_agents as approver: %q", msg)
	}
	if n := countTrail(t, h.st, "sam", "admin_mcp.tool_call", `tool:"pam___list_agents" client:"claude-desktop/9" status:refused`); n != 1 {
		t.Fatalf("refusal rows: %d", n)
	}
	// The approvals an assistant sees are exactly the ones its human may decide.
	sc, msg := h.adminCall(sam.Token, samSID, "pam___list_approvals", nil)
	if msg != "" {
		t.Fatal(msg)
	}
	q := sc.([]any)
	if len(q) != 1 || q[0].(map[string]any)["tool"] != "list_targets" {
		t.Fatalf("sam's queue: %v", sc)
	}
	daveSID := h.adminInit(dave.Token)
	sc, _ = h.adminCall(dave.Token, daveSID, "pam___list_approvals", nil)
	if q := sc.([]any); len(q) != 1 || q[0].(map[string]any)["tool"] != "list_credentials" {
		t.Fatalf("dave's queue: %v", sc)
	}
	// Nothing here decides: the surface has no such method or tool.
	resp, out := h.adminRPC(sam.Token, samSID, "approvals/approve", map[string]any{"call_id": q[0].(map[string]any)["call_id"]})
	h.want(resp, 200)
	if e, ok := out["error"].(map[string]any); !ok || e["code"].(float64) != -32601 {
		t.Fatalf("a decision method answered: %v", out)
	}
	if _, msg := h.adminCall(sam.Token, samSID, "pam___approve", map[string]any{}); !strings.Contains(msg, "unknown tool") {
		t.Fatalf("unknown tool: %q", msg)
	}
	if q, err := h.broker.PendingApprovalsFor(context.Background(), approverFor("sam", "sre-oncall")); err != nil || len(q) != 1 {
		t.Fatalf("the parked call changed: %v %v", q, err)
	}

	// A session minted for one human is refused for another.
	resp, _ = h.adminRPC(carol.Token, samSID, "tools/list", nil)
	h.want(resp, 404)

	// carol, an auditor: the read-audit tools answer; the approver tool is neither listed nor usable.
	carolSID := h.adminInit(carol.Token)
	names = h.adminTools(carol.Token, carolSID)
	for _, n := range []string{"pam___list_runs", "pam___get_run", "pam___audit_tail", "pam___verify_chain", "pam___risk", "pam___reviews", "pam___list_targets", "pam___list_grants"} {
		if !has(n) {
			t.Fatalf("auditor lacks %s: %v", n, names)
		}
	}
	if has("pam___list_approvals") || has("pam___list_agents") {
		t.Fatalf("auditor sees %v", names)
	}
	if _, msg := h.adminCall(carol.Token, carolSID, "pam___list_approvals", nil); !strings.Contains(msg, "requires approve") {
		t.Fatalf("list_approvals as auditor: %q", msg)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___list_runs", map[string]any{"limit": 10})
	runs := sc.([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["agent"] != "bot" {
		t.Fatalf("runs: %v", sc)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___get_run", map[string]any{"session": botSID})
	if evs := sc.(map[string]any)["events"].([]any); len(evs) != 2 || sc.(map[string]any)["agent"] != "bot" {
		t.Fatalf("run: %v", sc)
	}
	if _, msg := h.adminCall(carol.Token, carolSID, "pam___get_run", map[string]any{"session": "nope"}); msg != "no such run" {
		t.Fatalf("unknown run: %q", msg)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___audit_tail", map[string]any{"limit": 3})
	if len(sc.([]any)) != 3 {
		t.Fatalf("audit tail: %v", sc)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___verify_chain", nil)
	if sc.(map[string]any)["ok"] != true {
		t.Fatalf("verify: %v", sc)
	}
	if n := countTrail(t, h.st, "carol", "audit.verify", "ok:true"); n != 1 {
		t.Fatalf("verify rows: %d", n)
	}
	sc, msg = h.adminCall(carol.Token, carolSID, "pam___risk", nil)
	if msg != "" {
		t.Fatalf("risk: %s", msg)
	}
	if reps := sc.([]any); len(reps) != 2 {
		t.Fatalf("risk: %v", sc)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___risk", map[string]any{"agent": "bot"})
	if sc.(map[string]any)["level"] != "low" {
		t.Fatalf("bot's risk: %v", sc)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___reviews", nil)
	if _, ok := sc.(map[string]any)["findings"]; !ok {
		t.Fatalf("reviews: %v", sc)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___list_grants", map[string]any{"target": "web-01"})
	if gs := sc.([]any); len(gs) != 1 || gs[0].(map[string]any)["agent"] != "bot" {
		t.Fatalf("grants: %v", sc)
	}
	if _, msg := h.adminCall(carol.Token, carolSID, "pam___list_grants", map[string]any{"target": "nope"}); msg != "target not found" {
		t.Fatalf("unknown target: %q", msg)
	}
	if _, msg := h.adminCall(carol.Token, carolSID, "pam___list_grants", map[string]any{"targett": "web-01"}); !strings.Contains(msg, "unknown argument") {
		t.Fatalf("undeclared argument: %q", msg)
	}
	sc, _ = h.adminCall(carol.Token, carolSID, "pam___killswitch", nil)
	if sc.(map[string]any)["engaged"] != false {
		t.Fatalf("killswitch: %v", sc)
	}
	// The trail names the human and the client on every executed call.
	if n := countTrail(t, h.st, "carol", "admin_mcp.tool_call", `client:"claude-desktop/9" status:executed`); n < 9 {
		t.Fatalf("executed rows for carol: %d", n)
	}
	// No chain row was written by any of this: the chain still holds the agent's
	// two parked calls and nothing else.
	if evs, _ := h.st.ListChain(context.Background(), 100); len(evs) != 2 {
		t.Fatalf("the read-only surface wrote to the chain: %d rows", len(evs))
	}

	// The per-human rate, counted from the trail rows this surface writes
	// (refusals included): once sam has 30 rows in the minute, the next call is
	// refused and recorded once, the one after refused and not recorded again.
	for countTrail(t, h.st, "sam", "admin_mcp.tool_call", "") < 30 {
		if _, msg := h.adminCall(sam.Token, samSID, "pam___list_targets", nil); msg != "" {
			t.Fatalf("under the limit: %s", msg)
		}
	}
	if _, msg := h.adminCall(sam.Token, samSID, "pam___list_targets", nil); !strings.Contains(msg, "rate limit of 30") {
		t.Fatalf("31st call: %q", msg)
	}
	if _, msg := h.adminCall(sam.Token, samSID, "pam___list_targets", nil); !strings.Contains(msg, "rate limit of 30") {
		t.Fatalf("32nd call: %q", msg)
	}
	if n := countTrail(t, h.st, "sam", "admin_mcp.rate_limited", "rate:30"); n != 1 {
		t.Fatalf("rate rows for sam: %d", n)
	}
	// The limit is per human: carol is unaffected.
	if _, msg := h.adminCall(carol.Token, carolSID, "pam___list_targets", nil); msg != "" {
		t.Fatalf("carol throttled by sam's limit: %s", msg)
	}
	// DELETE ends the run; a stranger's DELETE is 404.
	req, _ := http.NewRequest("DELETE", h.srv.URL+"/admin/mcp", nil)
	req.Header.Set("X-API-Key", dave.Token)
	req.Header.Set("Mcp-Session-Id", samSID)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 404 {
		t.Fatalf("stranger DELETE: %d", resp.StatusCode)
	}
	req.Header.Set("X-API-Key", sam.Token)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 204 {
		t.Fatalf("own DELETE: %d", resp.StatusCode)
	}
}

// With the agent surface on its own listener, /admin/mcp lives only with the
// administration surface: the agent network never reaches it.
func TestAdminMCPNotOnAgentListener(t *testing.T) {
	h := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) { o.AdminMCP = true; o.SplitMCP = true })
	agentSrv := httptest.NewServer(h.server.MCPHandler())
	defer agentSrv.Close()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	req, _ := http.NewRequest("POST", agentSrv.URL+"/admin/mcp", bytes.NewReader(body))
	req.Header.Set("X-API-Key", adminKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 {
		t.Fatalf("agent listener served /admin/mcp: %d", resp.StatusCode)
	}
	// And the administration listener does serve it, for the bootstrap administrator too.
	sid := h.adminInit(adminKey)
	names := h.adminTools(adminKey, sid)
	if len(names) != 17 { // eleven from Phase 30, pam___get_result from Phase 32, pam___posture from Phase 43, pam___activity from Phase 59, pam___findings and pam___privilege_ranking from PAMv2's Phase 13, pam___lineage from its Phase 36
		t.Fatalf("administrator's table: %d tools %v", len(names), names)
	}
	sc, msg := h.adminCall(adminKey, sid, "pam___list_agents", nil)
	if msg != "" || len(sc.([]any)) != 2 {
		t.Fatalf("list_agents as admin: %v %q", sc, msg)
	}
	if n := countTrail(t, h.st, "admin", "admin_mcp.tool_call", `tool:"pam___list_agents" client:"claude-desktop/9" status:executed`); n != 1 {
		t.Fatalf("admin rows: %d", n)
	}
}
