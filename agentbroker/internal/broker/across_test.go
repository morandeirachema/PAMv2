package broker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

const acrossBroker = `
taint:
  approvers: [sre]
  untrusted: [echo]
  privileged: [admin_only]
rules:
  - id: not-twice
    tool: echo
    when: { args.target: db }
    after: { tool: echo, same: run, within_minutes: 10 }
    effect: deny
  - id: budgeted
    tool: echo
    when: { args.target: web }
    effect: allow
    budget: { calls: 1, per_minutes: 10 }
  - id: echo
    tool: echo
    effect: allow
  - id: admin
    tool: admin_only
    effect: allow
`

// brokenAcross is a store that fails where it is told to.
type brokenAcross struct {
	*memstore.Memstore
	find, spend, taint, read bool
}

var errDown = errors.New("db down")

func (b *brokenAcross) FindChain(ctx context.Context, q store.ChainQuery) ([]store.ChainEvent, error) {
	if b.find {
		return nil, errDown
	}
	return b.Memstore.FindChain(ctx, q)
}

func (b *brokenAcross) SpendBudget(ctx context.Context, key string, start time.Time, limit int) (int, bool, error) {
	if b.spend {
		return 0, false, errDown
	}
	return b.Memstore.SpendBudget(ctx, key, start, limit)
}

func (b *brokenAcross) TaintRun(ctx context.Context, t *store.RunTaint) (bool, error) {
	if b.taint {
		return false, errDown
	}
	return b.Memstore.TaintRun(ctx, t)
}

func (b *brokenAcross) GetRunTaint(ctx context.Context, run string) (*store.RunTaint, error) {
	if b.read {
		return nil, errDown
	}
	return b.Memstore.GetRunTaint(ctx, run)
}

// TestAcrossCallsFailClosed: what policy reads across calls is never guessed.
// A record that cannot be read denies the call the rule would have judged; a
// budget that cannot be counted, a taint that cannot be read or written, and
// a broker given no such state at all, refuse the call, and the tool does not
// run. Each refusal is on the chain.
func TestAcrossCallsFailClosed(t *testing.T) {
	ctx := context.Background()
	call := func(target string) Call {
		return Call{Tool: "echo", Args: Args{"target": target}, SessionID: "run-1"}
	}
	for name, c := range map[string]struct {
		broken brokenAcross
		target string
		status Status
		reason string
	}{
		"the record unread":            {brokenAcross{find: true}, "db", StatusDenied, policy.ReasonRecordUnread},
		"the budget uncounted":         {brokenAcross{spend: true}, "web", StatusFailed, reasonPolicyState},
		"the taint unwritten":          {brokenAcross{taint: true}, "other", StatusFailed, reasonPolicyState},
		"the run's state unread":       {brokenAcross{read: true}, "other", StatusFailed, reasonPolicyState},
		"nothing broken, a clean call": {brokenAcross{}, "other", StatusExecuted, ""},
	} {
		ms := memstore.New()
		c.broken.Memstore = ms
		b, tool := newBroker(t, acrossBroker, ms)
		b.WithAcross(&c.broken)
		out := b.ProcessCall(ctx, bot, call(c.target))
		if out.Status != c.status || out.Reason != c.reason {
			t.Errorf("%s: %s %q, want %s %q", name, out.Status, out.Reason, c.status, c.reason)
		}
		if ran := tool.ran > 0; ran != (c.status == StatusExecuted) {
			t.Errorf("%s: the tool ran %d times", name, tool.ran)
		}
		// The record is the outcome's own: a call nobody could judge is an
		// operator's stop, not the agent's failure (gap G75), and a risk
		// score reads the difference.
		evs, _ := ms.ListChain(ctx, 0)
		if len(evs) == 0 || evs[len(evs)-1].Action != ActionOf(out) {
			t.Errorf("%s: the chain ends with %+v", name, evs)
		}
		if unjudged := out.Reason == reasonPolicyState; unjudged != IsOperatorStop(out) || unjudged != (ActionOf(out) == ActionToolCallStopped) {
			t.Errorf("%s: recorded as %s, an operator's stop: %v", name, ActionOf(out), IsOperatorStop(out))
		}
	}

	// A broker that was given no state: a rule that reads the record denies,
	// a budget refuses, and nothing is ever tainted.
	ms := memstore.New()
	b, tool := newBroker(t, acrossBroker, ms)
	if out := b.ProcessCall(ctx, bot, call("db")); out.Status != StatusDenied || out.Reason != policy.ReasonRecordUnread || out.RuleID != "not-twice" {
		t.Fatalf("a rule that reads a record nobody gave: %+v", out)
	}
	if out := b.ProcessCall(ctx, bot, call("web")); out.Status != StatusFailed || out.Reason != reasonPolicyState {
		t.Fatalf("a budget nobody can count: %+v", out)
	}
	if out := b.ProcessCall(ctx, bot, call("other")); out.Status != StatusExecuted || tool.ran != 1 {
		t.Fatalf("a call that reads nothing: %+v", out)
	}
}

// TestAcrossCallsInTheLoop: the same policy with its state. A rule about the
// run refuses the second call and not one in another run; the budget lets one
// through; an untrusted tool taints its run before it runs, once, and the
// run's privileged call then waits for a human; each thing policy did beyond
// a verdict is handed on, once.
func TestAcrossCallsInTheLoop(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New()
	b, tool := newBroker(t, acrossBroker, ms)
	var events []PolicyEvent
	b.WithAcross(ms).WithOnPolicyEvent(func(_ context.Context, _ *agentid.Identity, ev PolicyEvent) { events = append(events, ev) })
	kinds := func() string {
		var out []string
		for _, ev := range events {
			out = append(out, ev.Kind+":"+ev.Run)
		}
		return strings.Join(out, " ")
	}
	in := func(run, target string) Outcome {
		return b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": target}, SessionID: run})
	}
	// Nothing ran in run-1 yet: the rule about the run does not match.
	if out := in("run-1", "db"); out.Status != StatusExecuted || out.RuleID != "echo" {
		t.Fatalf("the first call: %+v", out)
	}
	if out := in("run-1", "db"); out.Status != StatusDenied || out.RuleID != "not-twice" {
		t.Fatalf("the second call in the run: %+v", out)
	}
	if out := in("run-2", "db"); out.Status != StatusExecuted {
		t.Fatalf("the same call in another run: %+v", out)
	}
	// The budget: one, then none, for this agent; a refusal spends nothing.
	if out := in("run-3", "web"); out.Status != StatusExecuted || out.RuleID != "budgeted" {
		t.Fatalf("the budgeted call: %+v", out)
	}
	for i := 0; i < 2; i++ {
		if out := in("run-3", "web"); out.Status != StatusDenied || !strings.Contains(out.Reason, "the budget of rule budgeted is spent: 1 calls per 10 minutes") {
			t.Fatalf("past the budget: %+v", out)
		}
	}
	if tool.ran != 3 {
		t.Fatalf("the tool ran %d times, want 3", tool.ran)
	}
	// Taint: echo is untrusted, so each run that ran it is tainted, once.
	for _, run := range []string{"run-1", "run-2", "run-3"} {
		taint, err := ms.GetRunTaint(ctx, run)
		if err != nil || taint.Tool != "echo" || taint.Agent != "bot" {
			t.Fatalf("%s: %+v %v", run, taint, err)
		}
	}
	if _, err := ms.GetRunTaint(ctx, "run-4"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a run that ran nothing is tainted: %v", err)
	}
	if got := kinds(); got != "tainted:run-1 tainted:run-2 tainted:run-3 budget:run-3 budget:run-3" {
		t.Fatalf("what was handed on: %s", got)
	}
	if ev := events[3]; ev.RuleID != "budgeted" || ev.Used != 1 || ev.Budget == nil || ev.Budget.Calls != 1 || !ev.WindowEnd.After(time.Now()) {
		t.Fatalf("the budget's event: %+v", ev)
	}
	// A tainted run's privileged call is not decided by the rule alone.
	d, err := b.decide(ctx, bot, "run-1", "admin_only", Args{"target": "x"})
	if err != nil || d.Effect != policy.EffectRequireApproval || !d.Tainted || strings.Join(d.Approvers, ",") != "sre" {
		t.Fatalf("a privileged call of a tainted run: %+v %v", d, err)
	}
	if d, err := b.decide(ctx, bot, "run-4", "admin_only", Args{"target": "x"}); err != nil || d.Effect != policy.EffectAllow || d.Tainted {
		t.Fatalf("a privileged call of a clean run: %+v %v", d, err)
	}
	// As of a moment before the run was tainted, it was not.
	if d, err := b.DecideAt(ctx, b.Engine(), bot, "run-1", "admin_only", Args{"target": "x"}, time.Now().Add(-time.Hour)); err != nil || d.Tainted {
		t.Fatalf("the run an hour ago: %+v %v", d, err)
	}
	// And the record as of then held no earlier call.
	if d, err := b.DecideAt(ctx, b.Engine(), bot, "run-1", "echo", Args{"target": "db"}, time.Now().Add(-time.Hour)); err != nil || d.RuleID != "echo" {
		t.Fatalf("the rule about the run, an hour ago: %+v %v", d, err)
	}
}
