package api_test

import (
	"strings"
	"testing"
)

// TestAgentRuns proves a conversation can be reassembled: two sessions by the
// same agent come back as two runs with their own counts and events.
func TestAgentRuns(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	s1 := h.initialize(h.botKey)
	s2 := h.initialize(h.botKey)
	h.rpc(h.botKey, s1, "", "tools/call", map[string]any{"name": "list_targets"})
	h.rpc(h.botKey, s1, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "db-01"}}) // failed: not granted
	h.rpc(h.botKey, s2, "", "tools/call", map[string]any{"name": "rm_everything"})                                                    // denied
	var runs []map[string]any
	h.want(h.do("GET", "/api/runs", adminKey, nil, &runs), 200)
	if len(runs) != 2 || runs[0]["session_id"] != s2 || runs[0]["denied"].(float64) != 1 || runs[1]["session_id"] != s1 || runs[1]["executed"].(float64) != 1 || runs[1]["client"] != "test-client/1" || runs[1]["owner"] != "alice" {
		t.Fatalf("runs: %v", runs)
	}
	var run map[string]any
	h.want(h.do("GET", "/api/runs/"+s1, adminKey, nil, &run), 200)
	evs := run["events"].([]any)
	if run["agent"] != "bot" || len(evs) != 4 || evs[0].(map[string]any)["action"] != "broker.tool_call.requested" {
		t.Fatalf("run: %v", run)
	}
	// The chained digest resolves to the full arguments, verified on the way out.
	detail := evs[2].(map[string]any)["detail"].(string)
	hash := detail[len("call:"+evs[2].(map[string]any)["detail"].(string)[5:29])+1:]
	hash = hash[strings.Index(hash, "args_sha256:")+len("args_sha256:"):]
	hash = hash[:64]
	var full map[string]any
	h.want(h.do("GET", "/api/runs/args/"+hash, adminKey, nil, &full), 200)
	if full["args"].(map[string]any)["target"] != "db-01" {
		t.Fatalf("args: %v", full)
	}
	h.want(h.do("GET", "/api/runs/args/"+strings.Repeat("0", 64), adminKey, nil, nil), 404)
	h.want(h.do("GET", "/api/runs/args/short", adminKey, nil, nil), 400)
	h.want(h.do("GET", "/api/runs/nope", adminKey, nil, nil), 404)
	h.want(h.do("GET", "/api/runs", h.botKey, nil, nil), 401)
}
