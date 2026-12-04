package api_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/cmdguard"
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

type riskReport struct {
	Agent   string `json:"agent"`
	Level   string `json:"level"`
	Score   int    `json:"score"`
	Signals []struct {
		Action string `json:"action"`
		Weight int    `json:"weight"`
		Count  int    `json:"count"`
		Points int    `json:"points"`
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

// The score is read from the record and the threshold suspends: six policy
// denials (×2) and three blocked commands (×5, each also a failed outcome ×1)
// reach exactly 30 on the sixth denial, which is where the agent is suspended.
func TestRiskSignalsAndSuspension(t *testing.T) {
	rec := alert.NewRecorder()
	guard, _ := cmdguard.Parse(strings.NewReader(`\brm\s+-rf\b`))
	h := newMCPHarnessWith(t, riskPolicy, func(o *api.Options) {
		o.Alerts = rec
		o.Guard = guard
		o.RiskSuspendAt = 30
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

	for i := 0; i < 5; i++ {
		if r := call("db_query", map[string]any{"target": "db-01", "sql": "select 1"}); r["status"] != "denied" {
			t.Fatalf("denial %d: %v", i, r)
		}
	}
	if rep := risk(botID); rep.Level != "elevated" || rep.Score != 10 || len(rep.Signals) != 1 || rep.Signals[0].Action != "broker.tool_call.denied" || rep.Signals[0].Count != 5 {
		t.Fatalf("after five denials: %+v", rep)
	}
	for i := 0; i < 3; i++ {
		if r := call("ssh_exec", map[string]any{"target": "web-01", "command": "rm -rf /"}); r["status"] != "failed" || !strings.Contains(r["reason"].(string), "blocked") {
			t.Fatalf("blocked %d: %v", i, r)
		}
	}
	// 10 + 3×(5 blocked + 1 failed) = 28: still elevated, still active.
	rep := risk(botID)
	if rep.Level != "elevated" || rep.Score != 28 || len(rep.Signals) != 3 || rep.Signals[0].Action != "command.blocked" || rep.Signals[0].Points != 15 {
		t.Fatalf("after three blocked commands: %+v", rep)
	}
	if r := call("list_targets", nil); r["status"] != "executed" {
		t.Fatalf("still active at 28: %v", r)
	}

	// The sixth denial reaches 30: the response is the denial, and the agent is gone.
	if r := call("db_query", map[string]any{"target": "db-01", "sql": "select 1"}); r["status"] != "denied" {
		t.Fatalf("sixth denial: %v", r)
	}
	if resp, _ := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"}); resp.StatusCode != 401 {
		t.Fatalf("suspended agent answered %d", resp.StatusCode)
	}
	if rep := risk(botID); rep.Level != "high" || rep.Score != 30 {
		t.Fatalf("after suspension: %+v", rep)
	}
	ev := waitAlert(t, rec, "agent.suspended")
	if ev.Actor != "bot" || !strings.Contains(ev.Detail, "score 30") {
		t.Fatalf("alert: %+v", ev)
	}
	var trail []map[string]any
	h.want(h.do("GET", "/api/audit?limit=100", adminKey, nil, &trail), 200)
	found := false
	for _, e := range trail {
		if e["action"] == "agent.suspended" {
			d := e["detail"].(string)
			if e["actor"] != "system" || !strings.Contains(d, "agent:bot") || !strings.Contains(d, "reason:risk") || !strings.Contains(d, "score:30") || !strings.Contains(d, "level:high") || !strings.Contains(d, "parked:1") {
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
	if len(all) != 2 || all[0].Agent != "bot" || all[0].Score != 30 || all[1].Agent != "rogue" || all[1].Score != 0 {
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
	if rep.Level != "high" || rep.Score != 40 {
		t.Fatalf("%+v", rep)
	}
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	if callResult(t, out)["status"] != "executed" {
		t.Fatal("agent should still be active with the threshold off")
	}
}
