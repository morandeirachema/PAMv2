package activity

import (
	"fmt"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// TestBuild: each call is counted once, by the last outcome its rows in the
// period give it (a refusal at the gate and a collection settle nothing), with
// the user, target, tool and rule its rows name; rows outside the period and
// rows of no call are left out.
func TestBuild(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var evs []store.ChainEvent
	row := func(min int, actor, action, call, extra string) {
		evs = append(evs, store.ChainEvent{ID: int64(len(evs) + 1), Actor: actor, Action: action, TS: t0.Add(time.Duration(min) * time.Minute),
			Detail: fmt.Sprintf("call:%s tool:\"ssh_exec\" args_sha256:x args:{\"command\"=\"\\\"uptime\\\"\",\"target\"=\"\\\"prd\\\"\"}%s", call, extra)})
	}
	approval := func(min int, actor, action, call, extra string) {
		evs = append(evs, store.ChainEvent{ID: int64(len(evs) + 1), Actor: actor, Action: action, TS: t0.Add(time.Duration(min) * time.Minute),
			Detail: fmt.Sprintf("call:%s tool:\"ssh_exec\" args_sha256:x decider:\"bob\"%s", call, extra)})
	}
	row(-5, "bot", store.ActionToolCallExecuted, "before", ` rule:"r1"`)
	row(1, "bot", store.ActionToolCallRequested, "c1", ` rule:"r1"`)
	row(2, "bot", store.ActionToolCallExecuted, "c1", ` rule:"r1"`)
	row(3, "bot", store.ActionToolCallDenied, "c2", ` reason:"no rule"`)
	row(4, "bot", store.ActionToolCallPending, "c3", ` rule:"r2" user:"dana"`)
	approval(5, "bot", store.ActionApprovalRefused, "c3", ` reason:four-eyes user:"dana"`)
	approval(6, "bot", store.ActionApprovalGranted, "c3", ` user:"dana"`)
	row(7, "bot", store.ActionToolCallRequested, "c3", ` rule:"r2" approver:"bob" user:"dana"`)
	row(8, "bot", store.ActionToolCallExecuted, "c3", ` rule:"r2" user:"dana"`)
	row(9, "bot", store.ActionToolCallPending, "c4", ` rule:"r2"`)
	approval(10, "bot", store.ActionApprovalDenied, "c4", "")
	row(11, "rogue", store.ActionToolCallPending, "c5", ` rule:"r2"`)
	row(12, "rogue", store.ActionToolCallWithdrawn, "c5", ` rule:"r2"`)
	row(13, "bot", store.ActionToolCallPending, "c6", ` rule:"r2"`)
	approval(14, "bot", store.ActionApprovalExpired, "c6", "")
	row(15, "bot", store.ActionToolCallRequested, "c9", ` rule:"r1" approver:"bob" plan:"p#0"`)
	row(16, "bot", store.ActionToolCallExecuted, "c9", ` rule:"r1" plan:"p#0"`)
	row(17, "bot", store.ActionToolCallResumed, "c3", "")
	evs = append(evs, store.ChainEvent{ID: 99, Actor: "bot", Action: store.ActionPlanEnded, TS: t0.Add(18 * time.Minute), Detail: `plan:"p" unspent:0`})
	row(90, "bot", store.ActionToolCallExecuted, "after", ` rule:"r1"`)

	m := Build(evs, t0, t0.Add(time.Hour))
	if m.Calls != 7 || len(m.Agents) != 2 {
		t.Fatalf("%d calls of %d agents", m.Calls, len(m.Agents))
	}
	bot, rogue := m.Agents[0], m.Agents[1]
	if bot.Agent != "bot" || bot.Calls != 6 || len(bot.Users) != 1 || bot.Users[0] != "dana" || !bot.Last.Equal(t0.Add(16*time.Minute)) {
		t.Fatalf("bot: %+v", bot)
	}
	want := []Use{
		{Target: "prd", Tool: "ssh_exec", Outcome: Denied, Calls: 1},
		{Target: "prd", Tool: "ssh_exec", Rule: "r1", Outcome: Executed, Calls: 2, PlanSteps: 1, Approved: 1},
		{Target: "prd", Tool: "ssh_exec", Rule: "r2", Outcome: Denied, Calls: 1},
		{Target: "prd", Tool: "ssh_exec", Rule: "r2", Outcome: Expired, Calls: 1},
		{User: "dana", Target: "prd", Tool: "ssh_exec", Rule: "r2", Outcome: Executed, Calls: 1, Approved: 1},
	}
	if len(bot.Uses) != len(want) {
		t.Fatalf("bot's uses: %+v", bot.Uses)
	}
	for i, w := range want {
		g := bot.Uses[i]
		g.Last = time.Time{}
		if g != w {
			t.Errorf("use %d: %+v, want %+v", i, g, w)
		}
	}
	if rogue.Agent != "rogue" || rogue.Calls != 1 || rogue.Uses[0].Outcome != Withdrawn {
		t.Fatalf("rogue: %+v", rogue)
	}
}
