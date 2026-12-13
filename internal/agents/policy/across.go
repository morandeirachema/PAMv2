package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Phase 64 — policy across calls. A rule so far judged one call: who asks,
// which tool, which arguments. Four things it could not say are here.
//
//   - after: an earlier call that must not have happened, in the same run or
//     for the same person, within a window (separation of duties). The record
//     is read to decide; a record that cannot be read refuses the call.
//   - monitor: a rule that matches is recorded and alerted and decides
//     nothing: a rule tried before it is enforced.
//   - budget: how many calls a rule lets through in a window, counted for the
//     rule or for the tool, per agent.
//   - taint: after a run has executed a tool whose output is untrusted, its
//     calls to privileged tools need a human, whatever rule allowed them, and
//     a rule can read caller.run_tainted.
//
// None of them widens a rule: history refuses or parks and never allows, a
// monitor rule lets through only what the rules after it let through, a
// budget only refuses, and taint only parks.

// Scopes of an `after` condition.
const (
	SameRun  = "run"
	SameUser = "user"
)

// What a budget counts.
const (
	OfRule = "rule"
	OfTool = "tool"
)

// Bounds, so that a window is a number somebody meant.
const (
	MaxAfterMinutes  = 43200  // thirty days
	MaxBudgetMinutes = 43200  // thirty days
	MaxBudgetCalls   = 100000 // per window
)

// After is an earlier call that must not have happened. The rule it is on
// matches only when a call of Tool ran (or is running) in the same run, or
// for the same person, within the last WithinMinutes. "The same person" is
// the human behind the session; for an agent acting on its own, the agent.
type After struct {
	Tool          string `yaml:"tool" json:"tool"`
	Same          string `yaml:"same" json:"same"`
	WithinMinutes int    `yaml:"within_minutes" json:"within_minutes"`
}

// Budget bounds how many calls an allow rule lets one agent make in a window:
// calls under this rule (`of: rule`, the default) or calls of the tool under
// any rule (`of: tool`). The window is fixed: it starts on a multiple of
// PerMinutes since the epoch, the same on every replica.
type Budget struct {
	Calls      int    `yaml:"calls" json:"calls"`
	PerMinutes int    `yaml:"per_minutes" json:"per_minutes"`
	Of         string `yaml:"of,omitempty" json:"of,omitempty"`
}

// Window is how long the budget's window is.
func (b Budget) Window() time.Duration { return time.Duration(b.PerMinutes) * time.Minute }

// Taint is the policy file's `taint:` section: which tools return content
// nobody vouches for, which tools are privileged, and who decides a
// privileged call made by a run that has read such content.
type Taint struct {
	// Approvers decide a privileged call in a tainted run.
	Approvers []string `yaml:"approvers" json:"approvers"`
	// Untrusted are tools whose output is untrusted, beside every upstream
	// tool (`<target>__<tool>`); Trusted are upstream tools whose output the
	// operator vouches for.
	Untrusted []string `yaml:"untrusted,omitempty" json:"untrusted,omitempty"`
	Trusted   []string `yaml:"trusted,omitempty" json:"trusted,omitempty"`
	// Privileged are the tools a tainted run needs a human for. `delegate`
	// always is: a run that has read untrusted content does not hand its
	// authority to another agent, and another run, without one.
	Privileged []string `yaml:"privileged,omitempty" json:"privileged,omitempty"`
}

// DelegateTool is the tool that hands authority to another agent (Phase 31).
const DelegateTool = "delegate"

// Monitored is a rule marked `monitor` that matched a call and decided
// nothing: what it would have done.
type Monitored struct {
	RuleID string
	Effect Effect
	Reason string
}

// Facts is what a decision reads beyond the call itself: the record of what
// already happened. A zero Facts knows nothing, and a rule that asks it is
// answered by refusing the call.
type Facts struct {
	// Happened reports whether a call of tool ran since the moment given, in
	// the caller's run (SameRun) or for the caller's person (SameUser).
	Happened func(tool, same string, since time.Time) (bool, error)
	// Now is the moment of the decision (the zero value is time.Now).
	Now time.Time
}

func (f Facts) now() time.Time {
	if f.Now.IsZero() {
		return time.Now()
	}
	return f.Now
}

// ReasonRecordUnread is the denial of a call a rule could not judge because
// the record it reads was not available.
const ReasonRecordUnread = "a rule reads the record of earlier calls, and it could not be read"

// ReasonTainted is why a privileged call of a tainted run waits for a human.
const ReasonTainted = "the run has read untrusted content: a privileged call needs a human"

func validateAfter(id string, r *Rule) error {
	a := r.After
	if a == nil {
		return nil
	}
	switch {
	case r.Effect == EffectAllow:
		return fmt.Errorf("policy: rule %q: after is for a rule that denies or requires approval: an earlier call may refuse or park a call, never allow one", id)
	case !toolNameRE.MatchString(a.Tool) || ReservedTool(a.Tool):
		return fmt.Errorf("policy: rule %q: after.tool %q is not a tool a call can be made of", id, a.Tool)
	case a.Same != SameRun && a.Same != SameUser:
		return fmt.Errorf("policy: rule %q: after.same must be %s or %s, got %q", id, SameRun, SameUser, a.Same)
	case a.WithinMinutes < 1 || a.WithinMinutes > MaxAfterMinutes:
		return fmt.Errorf("policy: rule %q: after.within_minutes must be 1 to %d", id, MaxAfterMinutes)
	}
	return nil
}

func validateBudget(id string, r *Rule) error {
	b := r.Budget
	if b == nil {
		return nil
	}
	switch {
	case r.Effect != EffectAllow:
		return fmt.Errorf("policy: rule %q: a budget bounds the calls an allow rule lets through; this rule's effect is %s", id, r.Effect)
	case r.Monitor:
		return fmt.Errorf("policy: rule %q: a monitor rule lets nothing through, so it has no budget", id)
	case b.Calls < 1 || b.Calls > MaxBudgetCalls:
		return fmt.Errorf("policy: rule %q: budget.calls must be 1 to %d", id, MaxBudgetCalls)
	case b.PerMinutes < 1 || b.PerMinutes > MaxBudgetMinutes:
		return fmt.Errorf("policy: rule %q: budget.per_minutes must be 1 to %d", id, MaxBudgetMinutes)
	case b.Of != "" && b.Of != OfRule && b.Of != OfTool:
		return fmt.Errorf("policy: rule %q: budget.of must be %s or %s, got %q", id, OfRule, OfTool, b.Of)
	case b.Of == OfTool && r.Tool == "":
		return fmt.Errorf("policy: rule %q: budget.of: tool needs the rule to name its tool", id)
	}
	return nil
}

func validateTaint(t *Taint) error {
	if t == nil {
		return nil
	}
	t.Approvers = oneSpelling(t.Approvers)
	if len(t.Approvers) == 0 {
		return fmt.Errorf("policy: taint lists no approvers: a privileged call of a tainted run would wait for nobody")
	}
	seen := map[string]string{}
	for list, names := range map[string][]string{"untrusted": t.Untrusted, "trusted": t.Trusted, "privileged": t.Privileged} {
		for _, n := range names {
			if !toolNameRE.MatchString(n) || ReservedTool(n) {
				return fmt.Errorf("policy: taint.%s: %q is not a tool a call can be made of", list, n)
			}
			if list != "privileged" {
				if other, dup := seen[n]; dup && other != list {
					return fmt.Errorf("policy: taint: %q is listed as both trusted and untrusted", n)
				}
				seen[n] = list
			}
		}
	}
	for _, n := range t.Trusted {
		if !strings.Contains(n, "__") {
			return fmt.Errorf("policy: taint.trusted: %q is not an upstream tool (<target>__<tool>); a native tool's output is trusted unless listed under untrusted", n)
		}
	}
	return nil
}

// Taint returns the policy's taint section, or nil when it has none.
func (e *Engine) Taint() *Taint {
	if e == nil || e.taint == nil {
		return nil
	}
	t := *e.taint
	return &t
}

// UntrustedOutput reports whether a call of tool that executed taints its
// run: an upstream tool the operator did not vouch for, or a tool listed as
// untrusted. Without a taint section nothing does.
func (e *Engine) UntrustedOutput(tool string) bool {
	if e == nil || e.taint == nil {
		return false
	}
	if slices.Contains(e.taint.Untrusted, tool) {
		return true
	}
	return strings.Contains(tool, "__") && !slices.Contains(e.taint.Trusted, tool)
}

// Privileged reports whether a tainted run needs a human to call tool.
func (e *Engine) Privileged(tool string) bool {
	if e == nil || e.taint == nil {
		return false
	}
	return tool == DelegateTool || slices.Contains(e.taint.Privileged, tool)
}
