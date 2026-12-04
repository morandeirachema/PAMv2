package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

const approvalPolicy = `
rules:
  - id: prod-needs-a-human
    tool: ssh_exec
    agents: [bot]
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre-oncall]
    ttl_seconds: 120
    reason: "production change"
`

// TestHumanInTheLoop drives the whole approval story through the real
// transports: the agent parks over MCP, humans decide over REST, the agent
// collects over MCP, and the command ran exactly once on a host that accepts
// only the vaulted password.
func TestHumanInTheLoop(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, approvalPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	// The harness builds the broker without approvals; wire them here.
	h.broker.WithApproval(h.st, h.vault, time.Hour)

	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// Humans: alice (bot's owner, in sre-oncall), bob (sre-oncall), carol (auditor).
	var alice, bob, carol struct {
		Token string `json:"token"`
	}
	// Replace the harness alice with one in the group. Deleting her suspends the
	// two agents she owns (gap G11); re-enable them for the rest of the test.
	var del map[string]any
	h.want(h.do("DELETE", "/api/users/1", adminKey, nil, &del), 200)
	if del["agents_suspended"].(float64) != 2 {
		t.Fatalf("offboarding did not suspend the owned agents: %v", del)
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver", "groups": []string{"sre-oncall"}}, &alice), 201)
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/enable", int(a["id"].(float64))), adminKey, nil, nil), 200)
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)

	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}})
	res := callResult(t, out)
	if res["status"] != "pending_approval" || res["isError"] != false || res["resume_token"] == nil || res["expires_at"] == nil {
		t.Fatalf("%v", res)
	}
	token := res["resume_token"].(string)
	callID := res["call_id"].(string)
	if len(srv.Commands()) != 0 {
		t.Fatal("command ran before approval")
	}

	// Polling before the decision: still pending, token still alive.
	_, out = h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": token})
	if callResult(t, out)["status"] != "pending_approval" {
		t.Fatalf("%v", out)
	}

	// The queue: approvers in the rule's group see it, an approver outside it sees
	// nothing (G22), administrators see everything, auditors cannot list at all.
	var queue []map[string]any
	h.want(h.do("GET", "/api/approvals", bob.Token, nil, &queue), 200)
	if len(queue) != 1 || queue[0]["call_id"] != callID || queue[0]["owner"] != "alice" || queue[0]["reason"] != "production change" {
		t.Fatalf("queue: %v", queue)
	}
	var dave struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dave", "role": "approver", "groups": []string{"dba-oncall"}}, &dave), 201)
	var daveQueue []map[string]any
	h.want(h.do("GET", "/api/approvals", dave.Token, nil, &daveQueue), 200)
	if len(daveQueue) != 0 {
		t.Fatalf("an approver outside the rule's groups sees %v", daveQueue)
	}
	var adminQueue []map[string]any
	h.want(h.do("GET", "/api/approvals", adminKey, nil, &adminQueue), 200)
	if len(adminQueue) != 1 {
		t.Fatalf("admin queue: %v", adminQueue)
	}
	h.want(h.do("GET", "/api/approvals", carol.Token, nil, nil), 403)

	// Gates: wrong group → 403; owner → 403; unknown → 404.
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", carol.Token, nil, nil), 403)
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", alice.Token, nil, nil), 403)
	h.want(h.do("POST", "/api/approvals/nope/approve", bob.Token, nil, nil), 404)

	// Bob approves: executes now; the approver sees status, not output.
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", bob.Token, map[string]any{"reason": "change window"}, &decided), 200)
	if decided["status"] != "executed" || decided["result"] != nil {
		t.Fatalf("decided: %v", decided)
	}
	if cmds := srv.Commands(); strings.Join(cmds, "|") != "systemctl restart nginx" {
		t.Fatalf("host ran %v", cmds)
	}

	// The agent collects: once.
	_, out = h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": token})
	res = callResult(t, out)
	if res["status"] != "executed" || res["result"].(map[string]any)["output"] != "ran: systemctl restart nginx\n" {
		t.Fatalf("resume: %v", res)
	}
	_, out = h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": token})
	if out["error"] == nil {
		t.Fatal("token spent twice")
	}
	// A different agent cannot spend a fresh token either.
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "uptime"}})
	token2 := callResult(t, out)["resume_token"].(string)
	rsid := h.initialize(h.rogueKey)
	_, out = h.rpc(h.rogueKey, rsid, "", "broker/resume", map[string]any{"token": token2})
	if out["error"] == nil {
		t.Fatal("stranger spent a token")
	}
	// Deny path, and the result tells the agent why.
	call2 := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "reboot"}}))
	h.want(h.do("POST", "/api/approvals/"+call2["call_id"].(string)+"/deny", bob.Token, map[string]any{"reason": "no reboots on a Friday"}, nil), 200)
	res = callResult(t, mustRPC(h, h.botKey, sid, "broker/resume", map[string]any{"token": call2["resume_token"].(string)}))
	if res["status"] != "denied" || res["isError"] != true || res["reason"] != "no reboots on a Friday" {
		t.Fatalf("%v", res)
	}
	// Withdraw (G23): the agent cancels its own parked call by token; the queue
	// empties, the approver finds nothing to decide, and the outcome says why.
	call4 := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "ls"}}))
	w := callResult(t, mustRPC(h, h.botKey, sid, "broker/withdraw", map[string]any{"token": call4["resume_token"].(string)}))
	if w["status"] != "failed" || !strings.Contains(w["reason"].(string), "withdrawn") {
		t.Fatalf("withdraw: %v", w)
	}
	h.want(h.do("POST", "/api/approvals/"+call4["call_id"].(string)+"/approve", bob.Token, nil, nil), 404)
	_, wout := h.rpc(h.rogueKey, rsid, "", "broker/withdraw", map[string]any{"token": call4["resume_token"].(string)})
	if wout["error"] == nil {
		t.Fatal("a stranger withdrew another agent's call")
	}
	if res := callResult(t, mustRPC(h, h.botKey, sid, "broker/resume", map[string]any{"token": call4["resume_token"].(string)})); res["status"] != "failed" {
		t.Fatalf("withdrawn outcome: %v", res)
	}
	// Stale approval: disable bot after parking, then approve → 409, nothing runs.
	call3 := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "rm -rf /"}}))
	k, _ := h.st.GetAgentKeyByName(t.Context(), "bot")
	_ = h.st.SetAgentKeyDisabled(t.Context(), k.ID, true)
	h.want(h.do("POST", "/api/approvals/"+call3["call_id"].(string)+"/approve", bob.Token, nil, nil), 409)
	if len(srv.Commands()) != 1 {
		t.Fatalf("host ran %v", srv.Commands())
	}

	// Trail: the human decisions are audited under the humans; no secret anywhere.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	seen := map[string][]string{}
	for _, e := range evs {
		seen[e["action"].(string)] = append(seen[e["action"].(string)], e["actor"].(string))
		if strings.Contains(e["detail"].(string), "vaulted-pw") || strings.Contains(e["detail"].(string), token) {
			t.Fatalf("secret or token in audit: %v", e)
		}
	}
	if !contains(seen["broker.approval.granted"], "bob") || !contains(seen["broker.approval.denied"], "bob") || !contains(seen["broker.approval.refused"], "alice") || !contains(seen["auth.denied"], "carol") || !contains(seen["broker.tool_call.resumed"], "bot") || !contains(seen["broker.tool_call.pending_approval"], "bot") || !contains(seen["broker.tool_call.withdrawn"], "bot") {
		t.Fatalf("trail: %v", seen)
	}
}

func mustRPC(h *mcpHarness, key, sid, method string, params any) map[string]any {
	h.t.Helper()
	resp, out := h.rpc(key, sid, "", method, params)
	h.want(resp, 200)
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
