package api_test

import (
	"strings"
	"testing"
	"time"
)

// A human decision's primary-trail row and REST response name the agent whose
// call was decided; the outcome the agent collects does not carry the field (gap G36).
func TestApprovalRowsNameTheAgent(t *testing.T) {
	pol := `
rules:
  - id: park
    tool: list_targets
    effect: require_approval
    approvers: [sre]
`
	h := newMCPHarness(t, pol)
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre"}}, &bob), 201)
	resp, _ := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	sid := resp.Header.Get("Mcp-Session-Id")
	_, out := h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	sc := out["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["status"] != "pending_approval" {
		t.Fatalf("%v", sc)
	}
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+sc["call_id"].(string)+"/approve", bob.Token, nil, &decided), 200)
	if decided["agent"] != "bot" || decided["status"] != "executed" || decided["result"] != nil {
		t.Fatalf("decision response: %v", decided)
	}
	_, res := h.rpc(h.botKey, sid, "2025-06-18", "broker/resume", map[string]any{"token": sc["resume_token"]})
	collected := res["result"].(map[string]any)["structuredContent"].(map[string]any)
	if _, has := collected["agent"]; has || collected["status"] != "executed" {
		t.Fatalf("collected outcome: %v", collected)
	}
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=100", adminKey, nil, &evs), 200)
	for _, e := range evs {
		if e["action"] == "broker.approval.granted" {
			if d := e["detail"].(string); !strings.Contains(d, `agent:"bot"`) || strings.Contains(d, "agent:-") {
				t.Fatalf("approval row: %s", d)
			}
			return
		}
	}
	t.Fatal("no broker.approval.granted row")
}
