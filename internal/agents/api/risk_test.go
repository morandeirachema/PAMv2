package api_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
)

// riskPolicy: inventory allowed, a parked call available, ssh allowed on the
// web host (the deny list, not policy, stops the blocked command) and no rule
// at all for db_query, so each db_query is a policy denial.
const riskPolicy = `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: creds-need-a-human
    tool: list_credentials
    effect: require_approval
    approvers: [admin]
  - id: web-ssh
    tool: ssh_exec
    agents: [bot]
    when:
      args.target: web-01
    effect: allow
`

// riskReport is the one engine's report on an agent (PAMv2's Phase 13).
type riskReport struct {
	Agent   string `json:"agent"`
	Level   string `json:"level"`
	Score   int    `json:"score"`
	Signals []struct {
		Name   string `json:"name"`
		Count  int    `json:"count"`
		Points int    `json:"points"`
		Theme  string `json:"theme"`
		Attack string `json:"attack"`
	} `json:"signals"`
}

func agentID(t *testing.T, h *mcpHarness, name string) int {
	t.Helper()
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		if a["name"] == name {
			return int(a["id"].(float64))
		}
	}
	t.Fatalf("agent %s not listed", name)
	return 0
}

// waitAlert drains the recorder until an alert of the type arrives (or fails).
func waitAlert(t *testing.T, rec *alert.Recorder, typ string) alert.Event {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case ev := <-rec.Events:
			if ev.Type == typ {
				return ev
			}
		case <-timeout:
			t.Fatalf("no %s alert", typ)
		}
	}
}

// The score is read from the record by the one engine (PAMv2's Phase 13) and
// the threshold suspends: a policy denial and a blocked command are each a
// command_blocked (25), the blocked command's failed outcome a tool_failed
// (5); two denials and a blocked command make 80, the threshold, on the third
// refusal, which is where the agent is suspended.
func TestRiskSignalsAndSuspension(t *testing.T) {
	rec := alert.NewRecorder()
	guard, _ := cmdguard.New(cmdguard.ParseDeny(`\brm\s+-rf\b`))
	h := newMCPHarnessWith(t, riskPolicy, func(o *api.Options) {
		o.Alerts = rec
		o.Guard = guard
		o.RiskSuspendAt = 80
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	botID := agentID(t, h, "bot")
	rogueID := agentID(t, h, "rogue")
	risk := func(id int) riskReport {
		var rep riskReport
		h.want(h.do("GET", "/api/agents/"+strconv.Itoa(id)+"/risk", adminKey, nil, &rep), 200)
		return rep
	}
	if rep := risk(botID); rep.Level != "low" || rep.Score != 0 || len(rep.Signals) != 0 || rep.Agent != "bot" {
		t.Fatalf("clean agent: %+v", rep)
	}

	sid := h.initialize(h.botKey)
	call := func(name string, args map[string]any) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": name, "arguments": args})
		return callResult(t, out)
	}
	// A parked call, to be withdrawn by the suspension.
	parked := call("list_credentials", map[string]any{"target": "web-01"})
	if parked["status"] != "pending_approval" {
		t.Fatalf("park: %v", parked)
	}
	token := parked["resume_token"].(string)

	if r := call("db_query", map[string]any{"target": "db-01", "sql": "select 1"}); r["status"] != "denied" {
		t.Fatalf("a denial: %v", r)
	}
	if rep := risk(botID); rep.Level != "medium" || rep.Score != 25 || len(rep.Signals) != 1 || rep.Signals[0].Name != "command_blocked" || rep.Signals[0].Count != 1 || rep.Signals[0].Attack == "" {
		t.Fatalf("after a denial: %+v", rep)
	}
	if r := call("ssh_exec", map[string]any{"target": "web-01", "command": "rm -rf /"}); r["status"] != "failed" || !strings.Contains(r["reason"].(string), "blocked") {
		t.Fatalf("blocked: %v", r)
	}
	// 2×25 command_blocked + 5 tool_failed = 55: high, still active.
	rep := risk(botID)
	if rep.Level != "high" || rep.Score != 55 || len(rep.Signals) != 2 || rep.Signals[0].Name != "command_blocked" || rep.Signals[0].Points != 50 {
		t.Fatalf("after a blocked command: %+v", rep)
	}
	if r := call("list_targets", nil); r["status"] != "executed" {
		t.Fatalf("still active at 55: %v", r)
	}

	// The next denial reaches 80: the response is the denial, and the agent is gone.
	if r := call("db_query", map[string]any{"target": "db-01", "sql": "select 1"}); r["status"] != "denied" {
		t.Fatalf("sixth denial: %v", r)
	}
	if resp, _ := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"}); resp.StatusCode != 401 {
		t.Fatalf("suspended agent answered %d", resp.StatusCode)
	}
	if rep := risk(botID); rep.Level != "critical" || rep.Score != 80 {
		t.Fatalf("after suspension: %+v", rep)
	}
	ev := waitAlert(t, rec, "agent.suspended")
	if ev.Actor != "bot" || !strings.Contains(ev.Detail, "score 80") {
		t.Fatalf("alert: %+v", ev)
	}
	var trail []map[string]any
	h.want(h.do("GET", "/api/audit?limit=100", adminKey, nil, &trail), 200)
	found := false
	for _, e := range trail {
		if e["action"] == "agent.suspended" {
			d := e["detail"].(string)
			if e["actor"] != "system" || !strings.Contains(d, "agent:bot") || !strings.Contains(d, "reason:risk") || !strings.Contains(d, "score:80") || !strings.Contains(d, "level:critical") || !strings.Contains(d, "parked:1") {
				t.Fatalf("suspension row: %v", e)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("agent.suspended not in the trail")
	}
	// The other agent is untouched and clean.
	if rep := risk(rogueID); rep.Level != "low" || rep.Score != 0 {
		t.Fatalf("rogue: %+v", rep)
	}
	h.initialize(h.rogueKey)

	// Gating and order: an agent key is 401, an auditor reads the list, bot first.
	h.want(h.do("GET", "/api/risk", h.botKey, nil, nil), 401)
	var aud struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "aud", "role": "auditor"}, &aud), 201)
	var all []riskReport
	h.want(h.do("GET", "/api/risk", aud.Token, nil, &all), 200)
	if len(all) != 2 || all[0].Agent != "bot" || all[0].Score != 80 || all[1].Agent != "rogue" || all[1].Score != 0 {
		t.Fatalf("list: %+v", all)
	}
	h.want(h.do("GET", "/api/agents/999/risk", aud.Token, nil, nil), 404)

	// Reversible: an administrator re-enables; the withdrawn parked call is
	// collected as failed with the reason.
	h.want(h.do("POST", "/api/agents/"+strconv.Itoa(botID)+"/enable", adminKey, nil, nil), 200)
	sid2 := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid2, "", "broker/resume", map[string]any{"token": token})
	res := callResult(t, out)
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "suspended: risk") {
		t.Fatalf("withdrawn parked call: %v", res)
	}
	// The re-enable restarts the window (gap G47): bot is judged on what it
	// does from now, so it starts clean rather than one signal from suspension.
	if rep := risk(botID); rep.Score != 0 || rep.Level != "low" {
		t.Fatalf("after the re-enable: %+v", rep)
	}

}

// With the threshold off the score is reported and nothing is enforced.
func TestRiskThresholdOff(t *testing.T) {
	h := newMCPHarness(t, riskPolicy)
	sid := h.initialize(h.botKey)
	for i := 0; i < 20; i++ {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "db-01", "sql": "select 1"}})
		if callResult(t, out)["status"] != "denied" {
			t.Fatalf("denial %d", i)
		}
	}
	var rep riskReport
	h.want(h.do("GET", "/api/agents/"+strconv.Itoa(agentID(t, h, "bot"))+"/risk", adminKey, nil, &rep), 200)
	// 20 denials, at 25 each, reach the per-signal cap: 100, critical.
	if rep.Level != "critical" || rep.Score != 100 {
		t.Fatalf("%+v", rep)
	}
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	if callResult(t, out)["status"] != "executed" {
		t.Fatal("agent should still be active with the threshold off")
	}
}

// A busy agent that did nothing wrong is not a risk (audit of 2026-12-10):
// executed calls are volume, bounded by its rate and budget, and no part of
// an agent's score; one refusal after forty of them is one refusal.
func TestABusyAgentIsNotARisk(t *testing.T) {
	h := newMCPHarnessWith(t, riskPolicy, func(o *api.Options) { o.RiskSuspendAt = 50 })
	sid := h.initialize(h.botKey)
	for i := 0; i < 40; i++ {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
		if callResult(t, out)["status"] != "executed" {
			t.Fatalf("call %d", i)
		}
	}
	var rep riskReport
	id := strconv.Itoa(agentID(t, h, "bot"))
	h.want(h.do("GET", "/api/agents/"+id+"/risk", adminKey, nil, &rep), 200)
	if rep.Score != 0 || rep.Level != "low" {
		t.Fatalf("forty executed calls: %+v", rep)
	}
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "db-01", "sql": "select 1"}})
	if callResult(t, out)["status"] != "denied" {
		t.Fatal("want a denial")
	}
	h.want(h.do("GET", "/api/agents/"+id+"/risk", adminKey, nil, &rep), 200)
	if rep.Score != 25 {
		t.Fatalf("one denial after forty calls: %+v", rep)
	}
	if resp, _ := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"}); resp.StatusCode != 200 {
		t.Fatalf("one denial suspended a busy agent: %d", resp.StatusCode)
	}
}
