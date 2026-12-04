package storetest

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testPlans (Phase 58): a plan's steps are spent once, only by its subject in
// its run, under the same rule, inside the window after approval, and only
// the steps that needed a human; approval happens once; racing calls get a
// step once; the sweep forgets what is not live.
func testPlans(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	step := func(i int, hash, rule string, needs bool) store.PlanStep {
		return store.PlanStep{Index: i, Tool: "ssh_exec", ArgsHash: hash, Args: json.RawMessage(`{"command":"` + hash + `"}`), RuleID: rule, Approvers: []string{"sre"}, NeedsApproval: needs}
	}
	p := &store.Plan{CallID: "plan-1", Agent: "bot", Subject: "agent-key:7", RunID: "run.a", Purpose: "rolling restart", Minutes: 30, TokenHash: "tok-1",
		Steps: []store.PlanStep{step(0, "h-web1", "prod", true), step(1, "h-web2", "prod", true), step(2, "h-web2", "prod", true), step(3, "h-read", "reads", false)}}
	must(t, st.CreatePlan(ctx, p))
	wantErr(t, st.CreatePlan(ctx, &store.Plan{CallID: "plan-1", Agent: "x", Subject: "y", Purpose: "z", Minutes: 1}), store.ErrConflict)
	got, err := st.GetPlan(ctx, "plan-1")
	must(t, err)
	// The arguments are kept as JSON, as call_args keeps them: the same
	// document, not necessarily the same bytes (JSONB re-spaces them). The
	// step is matched by ArgsHash, the digest of the canonical bytes.
	var args map[string]any
	if err := json.Unmarshal(got.Steps[0].Args, &args); err != nil || args["command"] != "h-web1" || len(args) != 1 {
		t.Fatalf("a step's arguments read back as %s", got.Steps[0].Args)
	}
	if got.Purpose != "rolling restart" || len(got.Steps) != 4 || got.Steps[1].ArgsHash != "h-web2" ||
		got.Steps[0].Approvers[0] != "sre" || got.ApprovedAt != nil {
		t.Fatalf("read back %+v", got)
	}
	spend := func(subject, run, hash, rule, call string, at time.Time) (string, int, error) {
		return st.SpendPlanStep(ctx, store.StepMatch{Subject: subject, Run: run, Tool: "ssh_exec", ArgsHash: hash, RuleID: rule, Approvers: []string{"sre"}}, call, at)
	}
	// Nothing is spent before the approval.
	if _, _, err := spend("agent-key:7", "run.a", "h-web1", "prod", "c0", now); err != store.ErrNotFound {
		t.Fatalf("a step of an unapproved plan: %v", err)
	}
	must(t, st.ActivatePlan(ctx, "plan-1", "bob", now, now.Add(30*time.Minute)))
	wantErr(t, st.ActivatePlan(ctx, "plan-1", "eve", now, now.Add(time.Hour)), store.ErrConflict)
	wantErr(t, st.ActivatePlan(ctx, "plan-none", "bob", now, now.Add(time.Hour)), store.ErrNotFound)
	// Not another subject, run, tool's arguments, or rule; not a step that
	// needed no human; not after the window.
	for name, c := range map[string][4]string{
		"another subject":         {"agent-key:8", "run.a", "h-web1", "prod"},
		"another run":             {"agent-key:7", "run.b", "h-web1", "prod"},
		"other arguments":         {"agent-key:7", "run.a", "h-web9", "prod"},
		"another rule":            {"agent-key:7", "run.a", "h-web1", "other-rule"},
		"a step needing no human": {"agent-key:7", "run.a", "h-read", "reads"},
	} {
		if _, _, err := spend(c[0], c[1], c[2], c[3], "c-"+name, now.Add(time.Minute)); err != store.ErrNotFound {
			t.Fatalf("%s spent a step: %v", name, err)
		}
	}
	if _, _, err := spend("agent-key:7", "run.a", "h-web1", "prod", "late", now.Add(31*time.Minute)); err != store.ErrNotFound {
		t.Fatalf("a step after the window: %v", err)
	}
	// Not under another version of the tool (gap G71).
	if _, _, err := st.SpendPlanStep(ctx, store.StepMatch{Subject: "agent-key:7", Run: "run.a", Tool: "ssh_exec", ArgsHash: "h-web1", RuleID: "prod", Approvers: []string{"sre"}, ToolVersion: "pin-2"}, "c-repinned", now.Add(time.Minute)); err != store.ErrNotFound {
		t.Fatalf("a step spent under another tool version: %v", err)
	}
	// Not when the rule now names other approvers, more or fewer.
	for name, groups := range map[string][]string{"other approvers": {"dba"}, "more approvers": {"sre", "dba"}, "no approvers": nil} {
		m := store.StepMatch{Subject: "agent-key:7", Run: "run.a", Tool: "ssh_exec", ArgsHash: "h-web1", RuleID: "prod", Approvers: groups}
		if _, _, err := st.SpendPlanStep(ctx, m, "c-"+name, now.Add(time.Minute)); err != store.ErrNotFound {
			t.Fatalf("%s spent a step: %v", name, err)
		}
	}
	// Each step once; two equal steps twice.
	plan, idx, err := spend("agent-key:7", "run.a", "h-web1", "prod", "c1", now.Add(time.Minute))
	must(t, err)
	if plan != "plan-1" || idx != 0 {
		t.Fatalf("spent %s/%d", plan, idx)
	}
	if _, _, err := spend("agent-key:7", "run.a", "h-web1", "prod", "c2", now.Add(time.Minute)); err != store.ErrNotFound {
		t.Fatalf("a step spent twice: %v", err)
	}
	var wg sync.WaitGroup
	got2 := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, idx, err := spend("agent-key:7", "run.a", "h-web2", "prod", "race", now.Add(time.Minute)); err == nil {
				got2 <- idx
			}
		}(i)
	}
	wg.Wait()
	close(got2)
	seen := map[int]bool{}
	for idx := range got2 {
		if seen[idx] {
			t.Fatalf("step %d spent twice by racing calls", idx)
		}
		seen[idx] = true
	}
	if len(seen) != 2 {
		t.Fatalf("%d of the two equal steps were spent by eight racing calls", len(seen))
	}
	got, _ = st.GetPlan(ctx, "plan-1")
	if got.Steps[0].UsedBy != "c1" || got.Steps[0].UsedAt == nil || got.ApprovedBy != "bob" || got.Steps[3].UsedAt != nil {
		t.Fatalf("after spending: %+v", got)
	}
	// Ended by its agent with its token: nothing unspent runs after, and it
	// ends once. Not by another subject, and not a plan never approved.
	must(t, st.CreatePlan(ctx, &store.Plan{CallID: "plan-3", Agent: "bot", Subject: "agent-key:7", RunID: "run.a", Purpose: "waits", Minutes: 5, TokenHash: "tok-3",
		Steps: []store.PlanStep{step(0, "h-web3", "prod", true)}}))
	if _, err := st.EndPlan(ctx, "tok-3", "agent-key:7", now.Add(time.Minute)); err != store.ErrNotFound {
		t.Fatalf("ending a plan never approved: %v", err)
	}
	must(t, st.ActivatePlan(ctx, "plan-3", "bob", now, now.Add(5*time.Minute)))
	for name, c := range map[string][2]string{"another subject": {"tok-3", "agent-key:8"}, "another token": {"tok-1x", "agent-key:7"}, "no token": {"", "agent-key:7"}} {
		if _, err := st.EndPlan(ctx, c[0], c[1], now.Add(time.Minute)); err != store.ErrNotFound {
			t.Fatalf("%s ended a plan: %v", name, err)
		}
	}
	ended, err := st.EndPlan(ctx, "tok-3", "agent-key:7", now.Add(time.Minute))
	must(t, err)
	if ended.CallID != "plan-3" || len(ended.Steps) != 1 || ended.ExpiresAt == nil || !ended.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("ended %+v", ended)
	}
	if _, _, err := spend("agent-key:7", "run.a", "h-web3", "prod", "after-end", now.Add(2*time.Minute)); err != store.ErrNotFound {
		t.Fatalf("a step of an ended plan: %v", err)
	}
	if _, err := st.EndPlan(ctx, "tok-3", "agent-key:7", now.Add(2*time.Minute)); err != store.ErrNotFound {
		t.Fatalf("a plan ended twice: %v", err)
	}
	must(t, st.DeletePlan(ctx, "plan-3"))
	// The sweep forgets plans out of any window, and leaves a live one.
	must(t, st.CreatePlan(ctx, &store.Plan{CallID: "plan-2", Agent: "bot", Subject: "agent-key:7", RunID: "run.a", Purpose: "never approved", Minutes: 5}))
	n, err := st.SweepPlans(ctx, now.Add(time.Hour), now.Add(time.Minute))
	must(t, err)
	if n != 1 {
		t.Fatalf("swept %d plans, want the unapproved one", n)
	}
	if _, err := st.GetPlan(ctx, "plan-1"); err != nil {
		t.Fatal("the sweep took a live plan")
	}
	must(t, st.DeletePlan(ctx, "plan-1"))
	wantErr(t, st.DeletePlan(ctx, "plan-1"), store.ErrNotFound)
}
