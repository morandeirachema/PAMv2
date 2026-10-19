package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/alert"
	"github.com/morandeirachema/pamvmcp/internal/api"
	"github.com/morandeirachema/pamvmcp/internal/ratelimit"
)

func TestVolumeControlsAndAlerts(t *testing.T) {
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, inventoryPolicy, func(o *api.Options) {
		o.Limiter = ratelimit.New(3, time.Minute)
		o.BudgetPerDay = 2
		o.Alerts = rec
	})
	sid := h.initialize(h.botKey)
	call := func() map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
		return callResult(t, out)
	}
	// Budget of 2: two executed, the third refused for budget (within the rate window).
	for i := 0; i < 2; i++ {
		if r := call(); r["status"] != "executed" {
			t.Fatalf("call %d: %v", i, r)
		}
	}
	res := call()
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "budget") {
		t.Fatalf("%v", res)
	}
	// The fourth hits the rate limit (3/min) before the budget check.
	res = call()
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "rate limit") {
		t.Fatalf("%v", res)
	}
	// Rogue: a denial raises an alert; its own budget is untouched by bot's.
	rsid := h.initialize(h.rogueKey)
	_, out := h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	if callResult(t, out)["status"] != "denied" {
		t.Fatal("rogue should be denied")
	}
	types := map[string]int{}
	timeout := time.After(2 * time.Second)
	for len(types) < 3 {
		select {
		case ev := <-rec.Events:
			types[ev.Type]++
		case <-timeout:
			t.Fatalf("alerts seen: %v", types)
		}
	}
	if types["agent.budget_exhausted"] != 1 || types["agent.rate_limited"] != 1 || types["broker.tool_call.denied"] != 1 {
		t.Fatalf("alerts: %v", types)
	}
	// Audit rows for both refusals, under the agent.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	seen := map[string]string{}
	for _, e := range evs {
		seen[e["action"].(string)] = e["actor"].(string)
	}
	if seen["agent.budget_exhausted"] != "bot" || seen["agent.rate_limited"] != "bot" {
		t.Fatalf("%v", seen)
	}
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
