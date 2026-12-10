package api_test

import (
	"fmt"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/api"
)

// Gap G47: an administrator's re-enable sticks. The signals that suspended
// the agent are forgiven from that moment; it is suspended again only by
// what it does next.
func TestReenableRestartsRiskWindow(t *testing.T) {
	pol := `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
`
	h := newMCPHarnessWith(t, pol, func(o *api.Options) { o.RiskSuspendAt = 50 })
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var botID int
	for _, a := range agents {
		if a["name"] == "bot" {
			botID = int(a["id"].(float64))
		}
	}
	denied := func(sid string) {
		t.Helper()
		res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}))
		if res["status"] != "denied" {
			t.Fatalf("want a denial: %v", res)
		}
	}
	sid := h.initialize(h.botKey)
	denied(sid)
	denied(sid) // score 50: suspended
	resp, _ := h.rpc(h.botKey, sid, "2025-06-18", "ping", nil)
	h.want(resp, 401)

	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/enable", botID), adminKey, nil, nil), 200)
	sid = h.initialize(h.botKey)
	denied(sid) // score 25 since the re-enable: still active
	resp, _ = h.rpc(h.botKey, sid, "2025-06-18", "ping", nil)
	h.want(resp, 200)
	var rep struct {
		Score int `json:"score"`
	}
	h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/risk", botID), adminKey, nil, &rep), 200)
	if rep.Score != 25 {
		t.Fatalf("score since the re-enable = %d, want 25", rep.Score)
	}
	denied(sid) // score 50 again, from new behaviour: suspended
	resp, _ = h.rpc(h.botKey, sid, "2025-06-18", "ping", nil)
	h.want(resp, 401)
}
