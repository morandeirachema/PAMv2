package broker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 64 — policy across calls. The engine judges one call; what it may
// read beyond the call, and what a verdict costs or leaves behind, is the
// broker's: the record of earlier calls, whether the run is tainted, a
// rule's budget, a monitor rule's match.

// AcrossStore is the slice of the store policy across calls needs.
type AcrossStore interface {
	FindChain(ctx context.Context, q store.ChainQuery) ([]store.ChainEvent, error)
	SpendBudget(ctx context.Context, key string, windowStart time.Time, limit int) (used int, ok bool, err error)
	TaintRun(ctx context.Context, t *store.RunTaint) (first bool, err error)
	GetRunTaint(ctx context.Context, runID string) (*store.RunTaint, error)
}

// WithAcross gives the broker the record and the state its policy reads
// across calls. Without it a rule that reads the record refuses the call, a
// budget refuses the call, and no run is ever tainted.
func (b *Broker) WithAcross(st AcrossStore) *Broker { b.across = st; return b }

// Kinds of PolicyEvent.
const (
	PolicyMonitored       = "monitored"
	PolicyBudgetExhausted = "budget"
	PolicyRunTainted      = "tainted"
)

// PolicyEvent is something policy across calls did that the trail should
// say: a monitor rule matched, a budget refused a call, a run became tainted.
type PolicyEvent struct {
	Kind   string
	CallID string
	Run    string
	Tool   string
	RuleID string
	// Effect and Reason are a monitor rule's: what it would have done.
	Effect string
	Reason string
	// Budget is the budget that refused, Used how many of its calls were
	// counted, WindowEnd when the next window starts.
	Budget    *policy.Budget
	Used      int
	WindowEnd time.Time
	// Request is the identifier of the question put to the external
	// decision point (Phase 68); Reason is then what it said for an
	// administrator, or why it gave no answer.
	Request string
}

// WithOnPolicyEvent receives every PolicyEvent, after the fact: for the trail
// and the alerts. It decides nothing.
func (b *Broker) WithOnPolicyEvent(fn func(ctx context.Context, id *agentid.Identity, ev PolicyEvent)) *Broker {
	b.onPolicy = fn
	return b
}

func (b *Broker) policyEvent(ctx context.Context, id *agentid.Identity, ev PolicyEvent) {
	if b.onPolicy != nil {
		b.onPolicy(ctx, id, ev)
	}
}

// ErrPolicyState is a decision that could not be made because the state it
// reads (a run's taint) was unreadable. The call is refused.
var ErrPolicyState = errors.New("broker: the state policy reads is unavailable")

// reasonPolicyState is what an agent is told then.
const reasonPolicyState = "policy state unavailable; call refused"

// maxHistoryRows bounds the rows read to answer one `after`.
const maxHistoryRows = 256

// decide asks the engine about a call with what the broker knows beyond it:
// whether the run is tainted, and the record of earlier calls as of now.
//
// A call the engine does not deny is then put to the external decision
// point, when there is one (Phase 68): it can turn the verdict into a
// denial, and its silence into a refusal, and nothing else.
func (b *Broker) decide(ctx context.Context, id *agentid.Identity, run, tool string, args Args) (policy.Decision, error) {
	d, err := b.DecideAt(ctx, b.Engine(), id, run, tool, args, time.Time{})
	if err != nil {
		return d, err
	}
	return b.external(ctx, id, run, tool, args, d)
}

// DecideAt is decide for an engine and a moment a caller names: a what-if
// and a replay judge a call against the record as it stood at `at` (the zero
// value is now, with nothing left out).
func (b *Broker) DecideAt(ctx context.Context, eng *policy.Engine, id *agentid.Identity, run, tool string, args Args, at time.Time) (policy.Decision, error) {
	caller := callerOf(id)
	now := at
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Only a policy with a taint section taints a run, so only then is the
	// run's state read.
	if b.across != nil && run != "" && eng.Taint() != nil {
		t, err := b.across.GetRunTaint(ctx, run)
		switch {
		case err == nil:
			caller.RunTainted = at.IsZero() || !t.TaintedAt.After(at)
		case !errors.Is(err, store.ErrNotFound):
			return policy.Decision{}, fmt.Errorf("%w: %v", ErrPolicyState, err)
		}
	}
	facts := policy.Facts{Now: now}
	if b.across != nil {
		facts.Happened = func(earlier, same string, since time.Time) (bool, error) {
			return b.happened(ctx, id, run, earlier, same, since, at)
		}
	}
	return eng.Decide(caller, tool, args, facts), nil
}

// happened answers a rule's `after`: whether a call of tool ran, or was
// committed to run, since the moment given, in this run or for this person.
// It reads the `requested` rows: the row every executed call has, written
// before it ran. The store narrows; each row is then read field by field, so
// nothing a value spells inside another field is taken for the tool or the
// person.
func (b *Broker) happened(ctx context.Context, id *agentid.Identity, run, tool, same string, since, before time.Time) (bool, error) {
	q := store.ChainQuery{Action: ActionToolCallRequested, Since: since, Before: before, Contains: []string{"tool:" + Field(tool, 64)}, Limit: maxHistoryRows}
	user := ""
	if id != nil {
		user = id.User
	}
	switch same {
	case policy.SameRun:
		if run == "" {
			return false, nil
		}
		q.SessionID = run
	case policy.SameUser:
		// The person behind the session; for an agent acting on its own, the
		// agent: everything it ran.
		if user != "" {
			q.Contains = append(q.Contains, " user:"+Field(user, MaxUserRunes))
		} else if id != nil {
			q.Actor = id.AgentName
		}
	default:
		return false, fmt.Errorf("unknown scope %q", same)
	}
	rows, err := b.across.FindChain(ctx, q)
	if err != nil {
		return false, err
	}
	for _, ev := range rows {
		f := ParseFields(ev.Detail)
		if f["tool"] != tool {
			continue
		}
		if same == policy.SameUser && user != "" && f["user"] != user {
			continue
		}
		return true, nil
	}
	return false, nil
}

// reportMonitored hands each monitor rule that matched to the trail.
func (b *Broker) reportMonitored(ctx context.Context, id *agentid.Identity, c Call, callID string, d policy.Decision) {
	for _, m := range d.Monitored {
		b.policyEvent(ctx, id, PolicyEvent{Kind: PolicyMonitored, CallID: callID, Run: c.SessionID, Tool: c.Tool, RuleID: m.RuleID, Effect: string(m.Effect), Reason: m.Reason})
	}
}

// spendBudget takes one call out of the deciding rule's budget. It returns
// why the call is refused, "" when it may run; err when the count could not
// be made, which refuses the call too.
func (b *Broker) spendBudget(ctx context.Context, id *agentid.Identity, c Call, callID string, d policy.Decision) (string, error) {
	if d.Budget == nil {
		return "", nil
	}
	if b.across == nil {
		return "", ErrPolicyState
	}
	// The key names what is counted: an agent's calls under the rule, or of
	// the tool. A NUL cannot be in an agent name, a rule id's YAML or a tool.
	key, what := "rule\x00"+id.AgentName+"\x00"+d.RuleID, "rule "+d.RuleID
	if d.BudgetTool != "" {
		key, what = "tool\x00"+id.AgentName+"\x00"+d.BudgetTool, "tool "+d.BudgetTool
	}
	start := time.Now().UTC().Truncate(d.Budget.Window())
	used, ok, err := b.across.SpendBudget(ctx, key, start, d.Budget.Calls)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPolicyState, err)
	}
	if ok {
		return "", nil
	}
	end := start.Add(d.Budget.Window())
	b.policyEvent(ctx, id, PolicyEvent{Kind: PolicyBudgetExhausted, CallID: callID, Run: c.SessionID, Tool: c.Tool, RuleID: d.RuleID, Budget: d.Budget, Used: used, WindowEnd: end})
	return fmt.Sprintf("the budget of %s is spent: %d calls per %d minutes, until %s", what, d.Budget.Calls, d.Budget.PerMinutes, end.Format(time.RFC3339)), nil
}

// taint marks the run of a call that is about to execute a tool whose output
// nobody vouches for. It is marked before the tool runs: a mark that cannot
// be written refuses the call, and a tool that then fails has still answered
// with something of the upstream's.
func (b *Broker) taint(ctx context.Context, id *agentid.Identity, c Call, callID string) error {
	if b.across == nil || c.SessionID == "" || !b.Engine().UntrustedOutput(c.Tool) {
		return nil
	}
	first, err := b.across.TaintRun(ctx, &store.RunTaint{RunID: c.SessionID, Agent: id.AgentName, Tool: c.Tool, CallID: callID})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyState, err)
	}
	if first {
		b.policyEvent(ctx, id, PolicyEvent{Kind: PolicyRunTainted, CallID: callID, Run: c.SessionID, Tool: c.Tool})
	}
	return nil
}
