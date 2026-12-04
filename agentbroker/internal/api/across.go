package api

import (
	"context"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 64 — policy across calls, as the trail tells it. The broker decides;
// what its policy did beyond a verdict (a monitor rule that matched, a
// budget that refused, a run that became tainted) is written here, under the
// agent, and alerted where a human should hear of it now.

// onPolicyEvent records one PolicyEvent. It runs after the fact and decides
// nothing; a row that cannot be written is logged, as every best-effort row.
func (s *Server) onPolicyEvent(ctx context.Context, id *agentid.Identity, ev broker.PolicyEvent) {
	where := fmt.Sprintf("tool:%s call:%s", broker.Field(ev.Tool, 64), ev.CallID)
	if ev.Run != "" {
		where += " session:" + broker.Field(ev.Run, 64)
	}
	switch ev.Kind {
	case broker.PolicyMonitored:
		// What the rule would have done, had it been enforced: the verdict
		// the call actually met is on its own rows.
		s.audit(ctx, id.AgentName, store.ActionPolicyMonitored, fmt.Sprintf("rule:%s would:%s %s owner:%s reason:%s",
			broker.Field(ev.RuleID, 64), ev.Effect, where, broker.Field(id.OnBehalfOf, 64), broker.Field(ev.Reason, 200)))
		s.alert(ctx, store.ActionPolicyMonitored, id.AgentName, fmt.Sprintf("monitor rule %s matched %s (would %s)", broker.Field(ev.RuleID, 64), broker.Field(ev.Tool, 64), ev.Effect))
	case broker.PolicyBudgetExhausted:
		of := policy.OfRule
		if ev.Budget.Of != "" {
			of = ev.Budget.Of
		}
		s.audit(ctx, id.AgentName, store.ActionRuleBudgetExhausted, fmt.Sprintf("rule:%s of:%s %s owner:%s calls:%d per_minutes:%d used:%d until:%s",
			broker.Field(ev.RuleID, 64), of, where, broker.Field(id.OnBehalfOf, 64), ev.Budget.Calls, ev.Budget.PerMinutes, ev.Used, ev.WindowEnd.Format(time.RFC3339)))
		s.alert(ctx, store.ActionRuleBudgetExhausted, id.AgentName, fmt.Sprintf("budget of rule %s spent on %s: %d per %d minutes", broker.Field(ev.RuleID, 64), broker.Field(ev.Tool, 64), ev.Budget.Calls, ev.Budget.PerMinutes))
	case broker.PolicyRunTainted:
		// Not alerted: a run that reads an upstream is an ordinary run. What
		// follows from it, a privileged call parked, alerts as every parked
		// call does.
		s.audit(ctx, id.AgentName, store.ActionRunTainted, where+" owner:"+broker.Field(id.OnBehalfOf, 64))
	case broker.PolicyPDPDenied:
		// The decision point's own reason is for an administrator: it is on
		// this row and nowhere the agent reads. Not alerted: a denial is a
		// decision point doing its work, and the call's own denial alerts.
		s.audit(ctx, id.AgentName, store.ActionDecisionPointDenied, fmt.Sprintf("rule:%s would:%s %s owner:%s request:%s reason:%s",
			broker.Field(ev.RuleID, 64), ev.Effect, where, broker.Field(id.OnBehalfOf, 64), broker.Field(ev.Request, 64), broker.Field(ev.Reason, 300)))
	case broker.PolicyPDPFailed:
		s.audit(ctx, id.AgentName, store.ActionDecisionPointUnreachable, fmt.Sprintf("rule:%s would:%s %s owner:%s request:%s error:%s",
			broker.Field(ev.RuleID, 64), ev.Effect, where, broker.Field(id.OnBehalfOf, 64), broker.Field(ev.Request, 64), broker.Field(ev.Reason, 300)))
		// Every call is being refused while it lasts: a human should hear of
		// it now, once a minute and not once a call.
		if s.pdpMemo.due("pdp", time.Now()) {
			s.alert(ctx, store.ActionDecisionPointUnreachable, "system", "the external decision point gives no answer: every call policy does not deny is refused until it does ("+broker.Field(ev.Reason, 200)+")")
		}
	}
}

const (
	// budgetWindowsKept is how long a spent budget window is kept: past the
	// longest window a rule may name, with a day to spare.
	budgetWindowsKept = (policy.MaxBudgetMinutes + 24*60) * time.Minute
	// runTaintKept is how long a run's taint is kept. A session lives a day
	// and a modern run thirty idle minutes; a taint is kept far past both,
	// so that a replay of the record reads the runs as they were.
	runTaintKept = 90 * 24 * time.Hour
)

// SweepAcross forgets the budget windows and the run taints nothing can read
// any more; main's minute ticker calls it.
func SweepAcross(ctx context.Context, st store.Store, now time.Time) (int, error) {
	budgets, err := st.SweepBudgets(ctx, now.Add(-budgetWindowsKept))
	if err != nil {
		return 0, err
	}
	taints, err := st.SweepRunTaints(ctx, now.Add(-runTaintKept))
	return budgets + taints, err
}
