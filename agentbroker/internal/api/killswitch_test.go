package api_test

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

const killPolicy = `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: prod-needs-a-human
    tool: ssh_exec
    agents: [bot]
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre-oncall]
    ttl_seconds: 120
    reason: "production change"
`

// replicaWithAlerts is secondReplica with approvals wired, the SSH connector
// configured and the same alert recorder, so a decision taken on it is seen.
func replicaWithAlerts(t *testing.T, h *mcpHarness, policyYAML string, rec *alert.Recorder) *mcpHarness {
	t.Helper()
	b := newBrokerOver(t, h.st, policyYAML).WithApproval(h.st, h.vault, time.Hour)
	opts := api.Options{Version: "test-b", Agents: h.verifier, Broker: b, Alerts: rec, SSH: sshexec.Config{Timeout: 5 * time.Second}, SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	s, err := api.New(h.st, h.vault, h.resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}, server: s, broker: b, vault: h.vault, verifier: h.verifier, resolver: h.resolver, botKey: h.botKey, rogueKey: h.rogueKey}
}

// collectAlerts drains the recorder until it has been quiet for a moment and
// returns the event types seen.
func collectAlerts(rec *alert.Recorder) map[string]int {
	types := map[string]int{}
	for {
		select {
		case ev := <-rec.Events:
			types[ev.Type]++
		case <-time.After(300 * time.Millisecond):
			return types
		}
	}
}

// TestKillSwitchAcrossReplicas proves the Phase 22 claims over two servers
// sharing one store: a stop thrown on A refuses every call, collection,
// withdrawal and decision on B while initialize and tools/list still answer;
// a release on B restores A within a second and the parked call survived
// untouched; killing one agent on A is a 401 on B at once, withdraws its
// parked call (collected as failed: killed once re-enabled) and leaves the
// other agent alone; auditors can read the state but not throw it; the trail
// names the human for every step and the alerts fire.
func TestKillSwitchAcrossReplicas(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	a := newMCPHarnessWith(t, killPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts = rec
	})
	a.broker.WithApproval(a.st, a.vault, time.Hour)
	b := replicaWithAlerts(t, a, killPolicy, rec)

	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// bob approves (sre-oncall, owns nothing); carol audits.
	var bob, carol struct {
		Token string `json:"token"`
	}
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)

	// bot parks a production change on A.
	sid := a.initialize(a.botKey)
	res := callResult(t, mustRPC(a, a.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}}))
	if res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	token, callID := res["resume_token"].(string), res["call_id"].(string)

	// Released is the default; an auditor may read it and may not throw it;
	// engaging needs a reason; releasing what is not engaged is a conflict.
	var st map[string]any
	a.want(a.do("GET", "/api/killswitch", carol.Token, nil, &st), 200)
	if st["engaged"] != false {
		t.Fatalf("default state: %v", st)
	}
	a.want(a.do("POST", "/api/killswitch", carol.Token, map[string]any{"engaged": true, "reason": "x"}, nil), 403)
	a.want(a.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": true}, nil), 400)
	a.want(a.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": false, "reason": "x"}, nil), 409)

	// Engage on A.
	a.want(a.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": true, "reason": "incident 42"}, &st), 200)
	if st["engaged"] != true || st["by"] != "bob" || st["reason"] != "incident 42" {
		t.Fatalf("engaged state: %v", st)
	}
	a.want(a.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": true, "reason": "again"}, nil), 409)

	// B: a call is denied before policy and the denial is in the chain; the
	// parked call can be neither collected nor withdrawn, and its token is not
	// spent; the decision is refused; initialize and tools/list still answer.
	res = callResult(t, mustRPC(b, a.botKey, sid, "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}))
	if res["status"] != "denied" || !strings.Contains(res["reason"].(string), "kill switch engaged: incident 42") {
		t.Fatalf("call on B while engaged: %v", res)
	}
	denied := false
	for _, ev := range mustChain(t, a) {
		if ev.Action == broker.ActionToolCallStopped && strings.Contains(ev.Detail, "kill switch engaged") {
			denied = true
		}
	}
	if !denied {
		t.Fatal("the kill-switch denial is not in the chain")
	}
	res = callResult(t, mustRPC(b, a.botKey, sid, "broker/resume", map[string]any{"token": token}))
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "kill switch engaged") {
		t.Fatalf("resume on B while engaged: %v", res)
	}
	res = callResult(t, mustRPC(b, a.botKey, sid, "broker/withdraw", map[string]any{"token": token}))
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "kill switch engaged") {
		t.Fatalf("withdraw on B while engaged: %v", res)
	}
	b.want(b.do("POST", "/api/approvals/"+callID+"/approve", bob.Token, nil, nil), 409)
	sid2 := b.initialize(a.botKey)
	resp, _ := b.rpc(a.botKey, sid2, "", "tools/list", nil)
	b.want(resp, 200)
	b.want(b.do("GET", "/api/killswitch", carol.Token, nil, &st), 200)
	if st["engaged"] != true {
		t.Fatalf("B does not see the engaged state: %v", st)
	}

	// Release on B; A admits again within a second, and the parked call is
	// still parked with its token alive — the stop changed nothing.
	b.want(b.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": false, "reason": "contained"}, &st), 200)
	time.Sleep(1100 * time.Millisecond)
	res = callResult(t, mustRPC(a, a.botKey, sid, "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}))
	if res["status"] != "executed" {
		t.Fatalf("call on A after release: %v", res)
	}
	res = callResult(t, mustRPC(a, a.botKey, sid, "broker/resume", map[string]any{"token": token}))
	if res["status"] != "pending_approval" {
		t.Fatalf("parked call after the stop: %v", res)
	}
	if len(srv.Commands()) != 0 {
		t.Fatal("the host ran something")
	}

	// Kill bot on A: 401 on B at once, its parked call withdrawn, rogue untouched.
	var agents []map[string]any
	a.want(a.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	ids := map[string]int{}
	for _, ag := range agents {
		ids[ag["name"].(string)] = int(ag["id"].(float64))
	}
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/kill", ids["bot"]), carol.Token, map[string]any{"reason": "x"}, nil), 403)
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/kill", ids["bot"]), bob.Token, map[string]any{}, nil), 400)
	var killed map[string]any
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/kill", ids["bot"]), bob.Token, map[string]any{"reason": "exfil attempt"}, &killed), 200)
	if killed["parked_withdrawn"].(float64) != 1 {
		t.Fatalf("kill: %v", killed)
	}
	resp, _ = b.rpc(a.botKey, sid, "", "ping", nil)
	b.want(resp, 401)
	b.initialize(a.rogueKey) // the other agent is untouched
	var queue []map[string]any
	b.want(b.do("GET", "/api/approvals", bob.Token, nil, &queue), 200)
	if len(queue) != 0 {
		t.Fatalf("queue after kill: %v", queue)
	}
	if len(srv.Commands()) != 0 {
		t.Fatal("the host ran something")
	}
	// Re-enabled by an administrator, the agent collects failed: killed.
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/enable", ids["bot"]), adminKey, nil, nil), 200)
	sid3 := b.initialize(a.botKey)
	res = callResult(t, mustRPC(b, a.botKey, sid3, "broker/resume", map[string]any{"token": token}))
	if res["status"] != "failed" || res["reason"] != "killed" {
		t.Fatalf("collected after kill: %v", res)
	}
	// A retired agent cannot be killed: nothing is left to stop.
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/retire", ids["rogue"]), adminKey, nil, nil), 200)
	a.want(a.do("POST", fmt.Sprintf("/api/agents/%d/kill", ids["rogue"]), bob.Token, map[string]any{"reason": "x"}, nil), 409)

	// The trail names bob for every step, including the refused decision.
	var evs []map[string]any
	a.want(a.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	seen := map[string]string{}
	refused := false
	for _, e := range evs {
		act := e["action"].(string)
		switch act {
		case "killswitch.engaged", "killswitch.released", "agent.killed":
			seen[act] = e["actor"].(string)
		case broker.ActionApprovalRefused:
			if strings.Contains(e["detail"].(string), "reason:kill-switch") {
				refused = true
			}
		}
	}
	for _, act := range []string{"killswitch.engaged", "killswitch.released", "agent.killed"} {
		if seen[act] != "bob" {
			t.Fatalf("%s audited under %q: %v", act, seen[act], seen)
		}
	}
	if !refused {
		t.Fatal("the refused decision is not in the trail")
	}
	types := collectAlerts(rec)
	for _, typ := range []string{"killswitch.engaged", "agent.killed", "killswitch.released"} {
		if types[typ] == 0 {
			t.Fatalf("alert %s not raised: %v", typ, types)
		}
	}
}

// Gap G41: an agent that keeps calling while the switch is engaged is stopped,
// not suspended. Its refusals are chained as `stopped`, counted by no risk
// signal and alerted once (at the throw), so after the release it works again.
func TestKillSwitchIsNotAgentRisk(t *testing.T) {
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, killPolicy, func(o *api.Options) {
		o.Alerts = rec
		o.RiskSuspendAt = 4 // two denials would suspend
	})
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	sid := h.initialize(h.botKey)
	h.want(h.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": true, "reason": "incident 43"}, nil), 200)
	for i := 0; i < 6; i++ {
		res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}))
		if res["status"] != "denied" || !strings.Contains(fmt.Sprint(res["reason"]), "kill switch engaged") {
			t.Fatalf("call %d while engaged: %v", i, res)
		}
	}
	stopped, denied := 0, 0
	for _, ev := range mustChain(t, h) {
		switch ev.Action {
		case broker.ActionToolCallStopped:
			stopped++
		case broker.ActionToolCallDenied:
			denied++
		}
	}
	if stopped != 6 || denied != 0 {
		t.Fatalf("chain rows: stopped=%d denied=%d", stopped, denied)
	}
	alerts := collectAlerts(rec)
	if alerts[broker.ActionToolCallDenied] != 0 || alerts["killswitch.engaged"] != 1 {
		t.Fatalf("alerts: %v", alerts)
	}
	h.want(h.do("POST", "/api/killswitch", bob.Token, map[string]any{"engaged": false, "reason": "contained"}, nil), 200)
	time.Sleep(1100 * time.Millisecond) // the switch is read through a one-second cache
	res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}))
	if res["status"] != "executed" {
		t.Fatalf("after the release the agent should work, not be suspended: %v", res)
	}
	var risk struct {
		Score int `json:"score"`
	}
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		if a["name"] == "bot" {
			h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/risk", int(a["id"].(float64))), adminKey, nil, &risk), 200)
		}
	}
	if risk.Score != 0 {
		t.Fatalf("an operator stop scored as agent risk: %d", risk.Score)
	}
}
