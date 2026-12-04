package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/ratelimit"
)

func TestVolumeControlsAndAlerts(t *testing.T) {
	// Budget: two executed, the third refused for budget and alerted; a denial
	// by another agent alerts too and leaves bot's budget alone.
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.BudgetPerDay = 2
		o.Alerts = rec
	})
	sid := h.initialize(h.botKey)
	call := func(h *mcpHarness, sid string) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
		return callResult(t, out)
	}
	for i := 0; i < 2; i++ {
		if r := call(h, sid); r["status"] != "executed" {
			t.Fatalf("call %d: %v", i, r)
		}
	}
	res := call(h, sid)
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "budget") {
		t.Fatalf("%v", res)
	}
	rsid := h.initialize(h.rogueKey)
	_, out := h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	if callResult(t, out)["status"] != "denied" {
		t.Fatal("rogue should be denied")
	}
	types := drainAlerts(t, rec, 2)
	if types["agent.budget_exhausted"] != 1 || types["broker.tool_call.denied"] != 1 {
		t.Fatalf("alerts: %v", types)
	}

	// Rate: counted from the chain, so the third call within the minute is
	// refused whatever the budget, and the refusal itself writes no chain row.
	rec2 := alert.NewRecorder()
	h2 := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.RatePerMin = 2
		o.Alerts = rec2
	})
	sid2 := h2.initialize(h2.botKey)
	for i := 0; i < 2; i++ {
		if r := call(h2, sid2); r["status"] != "executed" {
			t.Fatalf("call %d: %v", i, r)
		}
	}
	for i := 0; i < 2; i++ {
		if r := call(h2, sid2); r["status"] != "failed" || !strings.Contains(r["reason"].(string), "rate limit") {
			t.Fatalf("rate refusal %d: %v", i, r)
		}
	}
	if types := drainAlerts(t, rec2, 2); types["agent.rate_limited"] != 2 {
		t.Fatalf("alerts: %v", types)
	}
	var evs []map[string]any
	h2.want(h2.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	seen := map[string]string{}
	for _, e := range evs {
		seen[e["action"].(string)] = e["actor"].(string)
	}
	if seen["agent.rate_limited"] != "bot" {
		t.Fatalf("%v", seen)
	}
}

// drainAlerts collects n alerts by type or fails after a short wait.
func drainAlerts(t *testing.T, rec *alert.Recorder, n int) map[string]int {
	t.Helper()
	types := map[string]int{}
	timeout := time.After(2 * time.Second)
	for got := 0; got < n; got++ {
		select {
		case ev := <-rec.Events:
			types[ev.Type]++
		case <-timeout:
			t.Fatalf("alerts seen: %v", types)
		}
	}
	return types
}

func TestChainVerificationEndpoints(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	sid := h.initialize(h.botKey)
	for i := 0; i < 3; i++ {
		h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	}
	var res map[string]any
	h.want(h.do("GET", "/api/audit/verify", adminKey, nil, &res), 200)
	if res["ok"] != true || res["count"].(float64) < 6 {
		t.Fatalf("%v", res)
	}
	var head map[string]any
	h.want(h.do("GET", "/api/audit/head", adminKey, nil, &head), 200)
	hd := head["head"].(map[string]any)
	if hd["sig"] == "" || hd["last_id"].(float64) == 0 || head["public_key"] == "" {
		t.Fatalf("%v", head)
	}
	// A floor above the real head reads as truncation → 409.
	h.want(h.do("GET", "/api/audit/verify?min_last_id=999999", adminKey, nil, &res), 409)
	if res["truncated"] != true {
		t.Fatalf("%v", res)
	}
	var chain []map[string]any
	h.want(h.do("GET", "/api/audit/chain?limit=2", adminKey, nil, &chain), 200)
	if len(chain) != 2 || chain[0]["hmac"] == nil {
		t.Fatalf("%v", chain)
	}
	// Cursor: the next page starts after the last id; limit=0 is clamped, never "all".
	var next []map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/audit/chain?after=%v&limit=2", chain[1]["id"]), adminKey, nil, &next), 200)
	if len(next) != 2 || next[0]["id"].(float64) <= chain[1]["id"].(float64) {
		t.Fatalf("cursor: %v", next)
	}
	var all []map[string]any
	h.want(h.do("GET", "/api/audit/chain?limit=0", adminKey, nil, &all), 200)
	if len(all) > 100 {
		t.Fatal("limit=0 must clamp to the default page")
	}
	// readyz reflects the store.
	h.want(h.do("GET", "/readyz", "", nil, nil), 200)
	var ocsfOut []map[string]any
	h.want(h.do("GET", "/api/audit/ocsf?limit=50", adminKey, nil, &ocsfOut), 200)
	if len(ocsfOut) == 0 || ocsfOut[0]["class_uid"] == nil || ocsfOut[0]["metadata"].(map[string]any)["product"].(map[string]any)["vendor_name"] != "PAMvMCP" {
		t.Fatalf("%v", ocsfOut[0])
	}
	// Auditors may verify; agents cannot reach the admin surface at all.
	var u struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "aud", "role": "auditor"}, &u), 201)
	h.want(h.do("GET", "/api/audit/verify", u.Token, nil, nil), 200)
	h.want(h.do("GET", "/api/audit/verify", h.botKey, nil, nil), 401)
}

// TestFailedAuthThrottled: failures count per client address on both surfaces
// and the window refuses with 429 before another attempt is tried; a valid key
// is unaffected on a different address, and X-Forwarded-For is honoured only
// for the configured hops.
func TestFailedAuthThrottled(t *testing.T) {
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.AuthFailures = ratelimit.New(3, time.Minute)
		o.TrustedProxyHops = 1
	})
	bad := func(path, header, val, xff string) int {
		req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set(header, val)
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 3; i++ {
		if c := bad("/mcp", "Authorization", "Bearer nope", "10.9.9.9"); c != 401 {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := bad("/mcp", "Authorization", "Bearer nope", "10.9.9.9"); c != 429 {
		t.Fatalf("fourth failure should be throttled: %d", c)
	}
	// Even the RIGHT key is refused from the throttled address, and the admin
	// surface shares the counter.
	if c := bad("/mcp", "Authorization", "Bearer "+h.botKey, "10.9.9.9"); c != 429 {
		t.Fatalf("throttled address with a valid key: %d", c)
	}
	if c := bad("/api/targets", "X-API-Key", "wrong", "10.9.9.9"); c != 429 {
		t.Fatalf("admin surface not sharing the counter: %d", c)
	}
	// Another address is unaffected; a spoofed extra hop does not help.
	if c := bad("/api/targets", "X-API-Key", "wrong", "10.8.8.8"); c != 401 {
		t.Fatalf("other address: %d", c)
	}
	if c := bad("/api/targets", "X-API-Key", "wrong", "1.2.3.4, 10.9.9.9"); c != 429 {
		t.Fatalf("spoofed leading hop should still resolve to the throttled client: %d", c)
	}
}

// TestBatchCap: a batch over mcp.MaxBatch is refused whole.
func TestBatchCap(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	sid := h.initialize(h.botKey)
	items := make([]string, 0, mcp.MaxBatch+1)
	for i := 0; i <= mcp.MaxBatch; i++ {
		items = append(items, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_targets"}}`, i))
	}
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", strings.NewReader("["+strings.Join(items, ",")+"]"))
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out["error"] == nil || !strings.Contains(out["error"].(map[string]any)["message"].(string), "exceeds") {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	evs, _ := h.st.ListChain(t.Context(), 0)
	if len(evs) != 0 {
		t.Fatalf("an oversized batch must do no work; chain has %d rows", len(evs))
	}
}
